"""The aiohttp application assembly and process entry (design doc §4, §6).

One middleware turns every error into the uniform JSON shape (design doc
§4), the second enforces the browser Origin rule: state-changing requests
that carry cookies must come from the conductor site's own origin (design
doc §4; iOS and podium requests authenticate with bearer tokens and carry no
cookies, so they are unaffected). The persistence context opens the SQLite
database, runs schema creation / migrations, and wires the store, the rate
limiter and the presence registry into the app. When a startup upgraded the
schema, ``serve`` runs the automatic post-upgrade checks and stops with the
pre-upgrade backup restored when they fail (design doc §9).

Usage examples:
    app = create_app(load_config())
    web.run_app(app, host=..., port=...)
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator

from aiohttp import web

from conductor_service import db as db_mod
from conductor_service.api import register_api_routes
from conductor_service.config import Config, same_origin
from conductor_service.db import Database, pre_upgrade_backup_path, restore_database_backup
from conductor_service.errors import error_code_for_status, error_response
from conductor_service.keys import (
    KEY_CONFIG,
    KEY_DB,
    KEY_PRESENCE,
    KEY_RATE_LIMITER,
    KEY_STORE,
)
from conductor_service.presence import ServicePresence
from conductor_service.proxy import register_proxy_routes
from conductor_service.proxy.protocol import raw_path_problem
from conductor_service.proxy.tunnel import KEY_TUNNELS
from conductor_service.ratelimit import RateLimiter
from conductor_service.site_pages import register_site_routes
from conductor_service.store import Store
from conductor_service.upgrade import UpgradeInfo, UpgradeVerificationError, verify_upgraded_service

logger = logging.getLogger(__name__)

# The upgrade key lives here instead of keys.py: its value type sits in
# upgrade.py, which imports the proxy protocol, which reaches back through
# api.common to keys.py — an import cycle the shared keys module must avoid.
KEY_UPGRADE = web.AppKey("upgrade", UpgradeInfo)

_API_SCOPE = "/api/conductor/"
_SERVICE_PREFIX = "/p/"
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})


@web.middleware
async def error_shape_middleware(request: web.Request, handler) -> web.StreamResponse:
    """Render every error (router, handler or unexpected) in the uniform JSON shape."""
    try:
        return await handler(request)
    except web.HTTPException as exc:
        if exc.status < 400:
            raise  # redirects and other 2xx/3xx answers pass through untouched
        return error_response(
            exc.status, error_code_for_status(exc.status), exc.reason or "request failed"
        )
    except asyncio.CancelledError:
        raise
    except Exception:
        logger.exception(
            "unhandled error while serving %s %s",
            request.method,
            redact_path_for_logs(request.path),
        )
        return error_response(500, "internal_error", "internal server error")


def redact_path_for_logs(path: str) -> str:
    """A log-safe request path: query strings dropped, short codes redacted (design doc §6, §9).

    Credentials must never enter logs. The device confirmation read carries
    the user code as its last path segment, so that segment is replaced with
    a placeholder; everything else in the path is structural and stays.
    """
    path = path.split("?", 1)[0]
    prefix = f"{_API_SCOPE}device-codes/"
    if path.startswith(prefix) and len(path) > len(prefix):
        return f"{prefix}{{redacted}}"
    return path


@web.middleware
async def proxy_path_middleware(request: web.Request, handler) -> web.StreamResponse:
    """Reject proxied request targets that hide path trickery (design doc §4).

    An encoded slash, a backslash, an empty path segment or a `.` / `..`
    segment answers 400 before routing touches the request; the connector
    re-checks the decoded path it receives.
    """
    if request.path.startswith(_SERVICE_PREFIX):
        problem = raw_path_problem(request.raw_path)
        if problem is not None:
            return error_response(400, "bad_request", f"malformed request path: {problem}")
    return await handler(request)


@web.middleware
async def browser_origin_middleware(request: web.Request, handler) -> web.StreamResponse:
    """Reject state-changing cookie requests whose Origin is not the conductor site.

    The rule covers the account APIs and the proxied service paths alike
    (design doc §4); iOS and podium requests authenticate with bearer tokens
    and carry no cookies, so they are unaffected.
    """
    if (
        request.method in _STATE_CHANGING_METHODS
        and (request.path.startswith(_API_SCOPE) or request.path.startswith(_SERVICE_PREFIX))
        and request.headers.get("Cookie")
    ):
        origin = request.headers.get("Origin")
        if origin is None or not same_origin(origin, request.app[KEY_CONFIG].public_url):
            return error_response(
                403,
                "forbidden",
                "browser requests that change data must come from the conductor site",
            )
    return await handler(request)


async def _persistence(app: web.Application) -> AsyncIterator[None]:
    """Open the database and wire the storage objects; close everything on shutdown."""
    config = app[KEY_CONFIG]
    config.home.mkdir(parents=True, exist_ok=True)
    db = Database(config.db_path)
    await db.connect()
    try:
        # init_schema backs the file up first when this startup upgrades the
        # schema (design doc §9); the backup path then drives verification.
        previous_version = await db.init_schema()
    except BaseException:
        await db.close()
        raise
    app[KEY_DB] = db
    store = Store(db)
    app[KEY_STORE] = store
    app[KEY_RATE_LIMITER] = RateLimiter(store)
    app[KEY_UPGRADE] = UpgradeInfo(
        previous_version=previous_version,
        backup_path=(
            pre_upgrade_backup_path(config.db_path)
            if previous_version is not None and previous_version < db_mod.SCHEMA_VERSION
            else None
        ),
    )
    yield
    await db.close()


def create_app(config: Config, presence: ServicePresence | None = None) -> web.Application:
    """Assemble the aiohttp application (route table + middlewares + lifecycle)."""
    app = web.Application(
        middlewares=[
            error_shape_middleware,
            proxy_path_middleware,
            browser_origin_middleware,
        ]
    )
    app[KEY_CONFIG] = config
    app[KEY_PRESENCE] = presence if presence is not None else ServicePresence()
    app[KEY_TUNNELS] = {}
    app.cleanup_ctx.append(_persistence)
    register_api_routes(app)
    register_proxy_routes(app)
    register_site_routes(app)
    return app


def _base_url_of(host: str, port: int) -> str:
    """The loopback-style origin of a bound (host, port); IPv6 hosts get brackets."""
    return f"http://{'[' + host + ']' if ':' in host else host}:{port}"


async def serve(
    config: Config,
    presence: ServicePresence | None = None,
    *,
    ready: asyncio.Event | None = None,
) -> None:
    """Run the service until cancelled (the CLI's process body).

    When this startup upgraded the database schema, the automatic post-upgrade
    checks run before the real address opens (design doc §9): while they run,
    the app answers only on a loopback-only listener on an ephemeral port, so
    no outside write can land between the pre-upgrade backup and a possible
    restore. An upgraded startup must either end up serving or restore: a
    failed check, a crashed check, or a real address that cannot open all
    stop the process and restore that backup, so the previous program version
    can run again. ``ready`` is set once the real site is up and any upgrade
    verification has passed.
    """
    app = create_app(config, presence)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    upgrade = app[KEY_UPGRADE]
    upgraded = upgrade.requires_verification
    # Which step a non-check failure belongs to, for the failure detail.
    phase = "the post-upgrade checks"
    verification_site: web.TCPSite | None = None
    try:
        if upgraded:
            # The real address must not take traffic before the checks pass:
            # a write served during verification would be answered successfully
            # and then lost when a failed check restores the pre-upgrade
            # backup. The checks run against a loopback-only listener instead.
            verification_site = web.TCPSite(runner, "127.0.0.1", 0)
            await verification_site.start()
            addr = runner.addresses[0]
            base_url = _base_url_of(str(addr[0]), int(addr[1]))
            logger.info(
                "schema upgraded from version %s; running the post-upgrade checks",
                upgrade.previous_version,
            )
            await verify_upgraded_service(config.db_path, app[KEY_DB], base_url, config.public_url)
            logger.info("post-upgrade checks passed")
            phase = "opening the service address"
        if verification_site is not None:
            await verification_site.stop()
        site = web.TCPSite(runner, host=config.host, port=config.port)
        await site.start()
        addr = runner.addresses[0]
        logger.info(
            "conductor service listening on %s:%s (public url %s)",
            addr[0],
            addr[1],
            config.public_url,
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        await runner.cleanup()
        if not upgraded:
            # A plain startup: no pre-upgrade backup exists, nothing to restore.
            raise
        # The upgraded startup did not complete (design doc §9): stop serving,
        # close the database, put the pre-upgrade file back, and exit non-zero
        # so the previous program version can run against it.
        assert upgrade.backup_path is not None
        restore_database_backup(config.db_path, upgrade.backup_path)
        detail = (
            exc.failures
            if isinstance(exc, UpgradeVerificationError)
            else [f"{phase} failed: {exc}"]
        )
        logger.error(
            "the upgraded startup did not complete (%s); the pre-upgrade database"
            " backup was restored and the service stopped",
            "; ".join(detail),
        )
        raise UpgradeVerificationError(detail) from exc
    if ready is not None:
        ready.set()
    try:
        await asyncio.Event().wait()
    finally:
        await runner.cleanup()
