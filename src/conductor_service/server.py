"""Assemble and run the aiohttp application.

The persistence context connects to PostgreSQL and initializes or verifies
schema version 6 before the listener opens. The request middlewares preserve
the documented JSON error, proxy path, and browser Origin behavior.

Usage examples:
    app = create_app(load_config())
    await serve(load_config())
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import suppress

from aiohttp import web

from conductor_service.access import (
    KEY_CLIENT_FLOWS,
    KEY_DEVICE_LOCKS,
    ClientFlowRegistry,
    DeviceLocks,
)
from conductor_service.api import register_api_routes
from conductor_service.config import Config, same_origin
from conductor_service.db import Database
from conductor_service.errors import error_code_for_status, error_response
from conductor_service.keys import (
    KEY_CONFIG,
    KEY_DB,
    KEY_PRESENCE,
    KEY_RATE_LIMITER,
    KEY_STORE,
    KEY_TEAM_ARTIFACTS,
    KEY_TEAM_DELIVERY,
    KEY_TEAM_RESOURCES,
    KEY_TEAM_SCHEDULER,
    KEY_TEAM_STORE,
    KEY_TEAM_TASKS,
)
from conductor_service.kubernetes_runtime import KubernetesRuntimeResourceDriver
from conductor_service.presence import ServicePresence
from conductor_service.proxy import KEY_TEAM_RUNTIME_PROXY, TeamRuntimeProxy, register_proxy_routes
from conductor_service.proxy.protocol import raw_path_problem
from conductor_service.proxy.tunnel import KEY_TUNNELS
from conductor_service.ratelimit import RateLimiter
from conductor_service.site_pages import register_site_routes
from conductor_service.store import Store
from conductor_service.team_artifacts import RegistryAdapter, TeamArtifacts
from conductor_service.team_delivery import (
    ManagedInstanceConnection,
    ManagedInstanceResolver,
    ManagedPodiumClient,
    TeamDelivery,
)
from conductor_service.team_resources import RuntimeResourceDriver, TeamResources
from conductor_service.team_scheduler import TeamScheduler
from conductor_service.team_security import EndpointCipher
from conductor_service.team_store import TeamStore
from conductor_service.team_tasks import TeamTasks

logger = logging.getLogger(__name__)

_API_SCOPE = "/api/conductor/"
_TEAM_API_SCOPE = "/api/conductor/team/v1/"
_SERVICE_PREFIX = "/p/"
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})
_KEY_START_TEAM_SCHEDULER = web.AppKey("start_team_scheduler", bool)
_KEY_MANAGED_INSTANCE_RESOLVER = web.AppKey(
    "managed_instance_resolver", ManagedInstanceResolver | None
)
_KEY_RUNTIME_RESOURCE_DRIVER = web.AppKey("runtime_resource_driver", RuntimeResourceDriver | None)
_KEY_REGISTRY_ADAPTER = web.AppKey("registry_adapter", RegistryAdapter | None)


@web.middleware
async def error_shape_middleware(request: web.Request, handler) -> web.StreamResponse:
    """Render every error in the uniform JSON response shape."""
    try:
        response = await handler(request)
    except web.HTTPException as exc:
        if exc.status < 400:
            raise
        response = error_response(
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
        response = error_response(500, "internal_error", "internal server error")
    if request.path.startswith(_TEAM_API_SCOPE):
        response.headers["Cache-Control"] = "no-store"
    return response


def redact_path_for_logs(path: str) -> str:
    """Remove query strings and device confirmation codes from a request path."""
    path = path.split("?", 1)[0]
    prefix = f"{_API_SCOPE}device-codes/"
    if path.startswith(prefix) and len(path) > len(prefix):
        return f"{prefix}{{redacted}}"
    return path


@web.middleware
async def proxy_path_middleware(request: web.Request, handler) -> web.StreamResponse:
    """Reject proxied targets containing ambiguous or unsafe path forms."""
    if request.path.startswith(_SERVICE_PREFIX):
        problem = raw_path_problem(request.raw_path)
        if problem is not None:
            return error_response(400, "bad_request", f"malformed request path: {problem}")
    return await handler(request)


@web.middleware
async def browser_origin_middleware(request: web.Request, handler) -> web.StreamResponse:
    """Reject state-changing cookie requests that do not come from this site."""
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
    """Connect PostgreSQL, initialize storage objects, and close the pool at shutdown."""
    database = Database(app[KEY_CONFIG].database_url)
    await database.connect()
    try:
        await database.init_schema()
    except BaseException:
        await database.close()
        raise
    app[KEY_DB] = database
    store = Store(database)
    app[KEY_STORE] = store
    endpoint_encryption = app[KEY_CONFIG].endpoint_encryption
    endpoint_cipher = EndpointCipher(endpoint_encryption) if endpoint_encryption else None
    app[KEY_TEAM_STORE] = TeamStore(database, endpoint_cipher)
    team_scheduler = TeamScheduler(database)
    app[KEY_TEAM_SCHEDULER] = team_scheduler
    managed_client = ManagedPodiumClient()
    configured_resolver = app[_KEY_MANAGED_INSTANCE_RESOLVER]
    runtime_config = app[KEY_CONFIG].team_runtime
    resource_driver = app[_KEY_RUNTIME_RESOURCE_DRIVER]
    if runtime_config is not None and resource_driver is None:
        default_driver = KubernetesRuntimeResourceDriver(
            app[KEY_CONFIG].database_url,
            registry_adapter=app[_KEY_REGISTRY_ADAPTER],
            runtime_config=runtime_config,
        )
        resource_driver = default_driver
        configured_resolver = configured_resolver or default_driver.resolve_managed_instance

    async def unavailable_resolver(
        _team_id: str, _instance_id: str
    ) -> ManagedInstanceConnection | None:
        return None

    resolver = configured_resolver or unavailable_resolver
    team_runtime_proxy = TeamRuntimeProxy(resolver)
    app[KEY_TEAM_RUNTIME_PROXY] = team_runtime_proxy
    team_delivery = TeamDelivery(
        database,
        app[KEY_TEAM_STORE],
        team_scheduler,
        managed_client,
        resolver,
    )
    app[KEY_TEAM_DELIVERY] = team_delivery
    app[KEY_TEAM_TASKS] = TeamTasks(
        database,
        app[KEY_TEAM_STORE],
        team_scheduler,
        team_delivery,
        app[KEY_CONFIG].team_max_queued_tasks,
    )
    team_resources = None
    team_artifacts = None
    if runtime_config is not None:
        assert resource_driver is not None
        team_resources = TeamResources(database, team_scheduler, runtime_config, resource_driver)
        app[KEY_TEAM_RESOURCES] = team_resources
        team_artifacts = TeamArtifacts(
            database,
            runtime_config,
            app[_KEY_REGISTRY_ADAPTER],
            resource_driver,
        )
        await team_artifacts.initialize()
        app[KEY_TEAM_ARTIFACTS] = team_artifacts
    app[KEY_RATE_LIMITER] = RateLimiter(store)
    scheduler_task = None
    delivery_task = None
    resources_task = None
    if app[_KEY_START_TEAM_SCHEDULER]:
        scheduler_task = asyncio.create_task(team_scheduler.run(), name="team-task-scheduler")
        if configured_resolver is not None:
            delivery_task = asyncio.create_task(team_delivery.run(), name="team-task-delivery")
        if team_resources is not None:
            resources_task = asyncio.create_task(
                team_resources.run(), name="team-runtime-resources"
            )
    try:
        yield
    finally:
        if scheduler_task is not None:
            scheduler_task.cancel()
            with suppress(asyncio.CancelledError):
                await scheduler_task
        if delivery_task is not None:
            delivery_task.cancel()
            with suppress(asyncio.CancelledError):
                await delivery_task
        if resources_task is not None:
            resources_task.cancel()
            with suppress(asyncio.CancelledError):
                await resources_task
        if team_resources is not None:
            await team_resources.close()
        if team_artifacts is not None:
            await team_artifacts.close()
        await team_runtime_proxy.close()
        await managed_client.close()
        await app[KEY_CLIENT_FLOWS].close()
        await database.close()


def create_app(
    config: Config,
    presence: ServicePresence | None = None,
    *,
    start_team_scheduler: bool = True,
    resolve_managed_instance: ManagedInstanceResolver | None = None,
    runtime_resource_driver: RuntimeResourceDriver | None = None,
    registry_adapter: RegistryAdapter | None = None,
) -> web.Application:
    """Assemble the aiohttp application route table, middleware, and lifecycle."""
    app = web.Application(
        middlewares=[
            error_shape_middleware,
            proxy_path_middleware,
            browser_origin_middleware,
        ]
    )
    app[KEY_CONFIG] = config
    app[_KEY_START_TEAM_SCHEDULER] = start_team_scheduler
    app[_KEY_MANAGED_INSTANCE_RESOLVER] = resolve_managed_instance
    app[_KEY_RUNTIME_RESOURCE_DRIVER] = runtime_resource_driver
    app[_KEY_REGISTRY_ADAPTER] = registry_adapter
    app[KEY_PRESENCE] = presence if presence is not None else ServicePresence()
    app[KEY_TUNNELS] = {}
    app[KEY_DEVICE_LOCKS] = DeviceLocks()
    app[KEY_CLIENT_FLOWS] = ClientFlowRegistry()
    app.cleanup_ctx.append(_persistence)
    register_api_routes(app)
    register_proxy_routes(app)
    register_site_routes(app)
    return app


async def serve(
    config: Config,
    presence: ServicePresence | None = None,
    *,
    ready: asyncio.Event | None = None,
    resolve_managed_instance: ManagedInstanceResolver | None = None,
    runtime_resource_driver: RuntimeResourceDriver | None = None,
    registry_adapter: RegistryAdapter | None = None,
) -> None:
    """Run the service until cancelled and set ``ready`` after the listener opens."""
    runner = web.AppRunner(
        create_app(
            config,
            presence,
            resolve_managed_instance=resolve_managed_instance,
            runtime_resource_driver=runtime_resource_driver,
            registry_adapter=registry_adapter,
        ),
        access_log=None,
    )
    await runner.setup()
    try:
        site = web.TCPSite(runner, host=config.host, port=config.port)
        await site.start()
        address = runner.addresses[0]
        logger.info(
            "conductor service listening on %s:%s (public url %s)",
            address[0],
            address[1],
            config.public_url,
        )
    except BaseException:
        await runner.cleanup()
        raise
    if ready is not None:
        ready.set()
    try:
        await asyncio.Event().wait()
    finally:
        await runner.cleanup()
