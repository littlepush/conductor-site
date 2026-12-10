"""The client-facing proxy entry points (design doc §4, §7).

`/connect/v1` authenticates a podium reverse token, performs the hello/ready
handshake, registers the tunnel in presence and the tunnel registry, and
pumps frames until the connection ends (a replacement connection for the
same service closes the previous one).

The `/p/{proxy_target_id}/...` routes resolve either a personal service tunnel
or a managed Team Podium instance and forward exactly the paths of §4:

- `/p/{id}` redirects to `/p/{id}/web/`; unknown or foreign services answer
  404 everywhere else so one account cannot discover another's services;
- `/web/{tail}` takes GET/HEAD, `/api/{tail}` the public API methods;
  private internal, conductor, and managed APIs are refused;
- personal services expose `/ws/client` and `/ws/terminal`; Team targets expose
  only `/ws/client`, and Team session/task writes must use the Team API.

Requests are rebuilt for the tunnel with the fixed header whitelist of
§7.2, the `token` query parameter stripped, and the `/p/{id}` prefix
removed; responses re-apply the response whitelist, rewrite `Location`
targets under the service prefix and stream the body through. Stage idle
timeouts, the busy limit and disconnects are handled with the tunnel
session's flow objects.

Usage examples:
    register_proxy_routes(app)   # called from server.create_app
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

import aiohttp
import asyncpg
from aiohttp import web

from conductor_service.access import KEY_CLIENT_FLOWS, KEY_DEVICE_LOCKS, ClientFlowGate
from conductor_service.api.common import (
    SESSION_COOKIE_NAME,
    bearer_reverse_device,
    bearer_token,
    current_bearer_user,
    current_web_user,
    session_token,
)
from conductor_service.config import same_origin
from conductor_service.errors import error_response, forbidden, not_found, unauthorized
from conductor_service.ids import now_ts
from conductor_service.keys import KEY_CONFIG, KEY_PRESENCE, KEY_STORE, KEY_TEAM_STORE
from conductor_service.proxy import tunnel as tunnel_module
from conductor_service.proxy.protocol import (
    FORWARDED_API_METHODS,
    FORWARDED_REQUEST_HEADERS,
    PROTOCOL_VERSION,
    ProtocolError,
    filter_response_headers,
    frame_error_response,
    strip_token_query,
    validate_local_http_path,
)
from conductor_service.proxy.tunnel import KEY_TUNNELS, TunnelSession
from conductor_service.security import sha256_digest
from conductor_service.team_delivery import ManagedInstanceConnection, ManagedInstanceResolver
from conductor_service.team_security import is_iam_credential_token

logger = logging.getLogger(__name__)

# The client body is cut into request_data frames of at most 1 MiB (§7.2).
REQUEST_CHUNK_BYTES = 1024 * 1024
# Frame headroom over the announced WebSocket message limit (header + JSON),
# mirroring what the podium connector dials the tunnel with.
WS_MESSAGE_HEADROOM_BYTES = 64 * 1024
CANCEL_FRAME_TIMEOUT_SECONDS = 1.0
TEAM_ACCESS_RECHECK_SECONDS = 1.0

SERVICE_PREFIX = "/p/"

_TEAM_OWNER_PERMISSIONS = frozenset(
    {"tasks:create", "tasks:read", "tasks:cancel", "tasks:answer", "config:read", "config:write"}
)
_TEAM_MEMBER_PERMISSIONS = frozenset(
    {"tasks:create", "tasks:read", "tasks:cancel", "tasks:answer", "config:read"}
)


class LocationRewriteError(Exception):
    """The upstream Location cannot be expressed under the service prefix (§7.2: 502)."""


@dataclass(frozen=True)
class ClientGrant:
    """The validated client token attached to one proxy request."""

    token_hash: bytes
    pat_hash: bytes
    service_id: str
    expires_at: str


@dataclass(frozen=True)
class TeamProxyGrant:
    """The membership or IAM credential authorizing one Team proxy request."""

    kind: str
    team_id: str
    user_id: str | None = None
    token_hash: bytes | None = None
    credential_id: str | None = None
    permissions: frozenset[str] = frozenset()


@dataclass(frozen=True)
class TeamProxyTarget:
    """One managed Podium instance selected by its stable public target ID."""

    team_id: str
    instance_id: str
    connection: ManagedInstanceConnection | None
    grant: TeamProxyGrant


@dataclass(frozen=True)
class TeamTargetResolution:
    """Distinguish a Team target from a personal service with the same route shape."""

    matched: bool
    target: TeamProxyTarget | None = None
    error: web.Response | None = None


@dataclass(frozen=True)
class TeamProxyOperation:
    """Authorization rule for one managed Podium HTTP operation."""

    action: str
    required_permission: str | None = None
    personal_member_only: bool = False


class TeamRuntimeProxy:
    """Open direct HTTP and WebSocket connections to managed Podium instances."""

    def __init__(self, resolver: ManagedInstanceResolver) -> None:
        self._resolver = resolver
        self._session: aiohttp.ClientSession | None = None

    async def resolve(self, team_id: str, instance_id: str) -> ManagedInstanceConnection | None:
        return await self._resolver(team_id, instance_id)

    def session(self) -> aiohttp.ClientSession:
        if self._session is None:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=None, connect=5),
                connector=aiohttp.TCPConnector(limit=1000),
                auto_decompress=False,
                raise_for_status=False,
            )
        return self._session

    async def close(self) -> None:
        if self._session is not None:
            await self._session.close()
            self._session = None


KEY_TEAM_RUNTIME_PROXY = web.AppKey("team_runtime_proxy", TeamRuntimeProxy)


# ---- route registration ------------------------------------------------------


def register_proxy_routes(app: web.Application) -> None:
    """Add the tunnel endpoint and the per-service proxy routes."""
    router = app.router
    router.add_get("/connect/v1", handle_connect)
    router.add_get("/p/{service_id}", handle_service_root)
    router.add_get("/p/{service_id}/web", handle_service_web_root)
    router.add_get("/p/{service_id}/web/{tail:.*}", handle_proxy_static)
    router.add_route("*", "/p/{service_id}/api/{tail:.*}", handle_proxy_api)
    router.add_get("/p/{service_id}/ws/client", handle_proxy_ws_client, allow_head=False)
    router.add_get("/p/{service_id}/ws/terminal", handle_proxy_ws_terminal, allow_head=False)
    # Registered last: everything under /p/{id} the routes above do not
    # allow. Other /ws/* paths get 403 (§4 refuses them explicitly),
    # everything else 404.
    router.add_route("*", "/p/{service_id}/{tail:.*}", handle_proxy_other)


# ---- small shared helpers ----------------------------------------------------


async def _resolve_service(
    request: web.Request,
) -> tuple[asyncpg.Record | None, ClientGrant | None, web.Response | None]:
    """The signed-in account's own service row, or the error response to return.

    Authentication comes first (401 without credentials); a service that
    does not exist or belongs to another account answers 404, so accounts
    cannot probe each other's service ids (design doc §4).
    """
    store = request.app[KEY_STORE]
    requested_service_id = request.match_info["service_id"]
    if "Authorization" in request.headers:
        raw_token = bearer_token(request)
        if raw_token is None:
            return None, None, _proxy_unauthorized()
        token_hash = sha256_digest(raw_token)
        credential = await store.get_client_token(token_hash, now_ts())
        if credential is None:
            return None, None, _proxy_unauthorized()
        if credential["service_id"] != requested_service_id:
            return None, None, not_found("service not found")
        service = await store.get_service(requested_service_id)
        if service is None:
            return None, None, not_found("service not found")
        return (
            service,
            ClientGrant(
                token_hash=token_hash,
                pat_hash=bytes(credential["pat_hash"]),
                service_id=credential["service_id"],
                expires_at=credential["expires_at"],
            ),
            None,
        )
    user = await current_web_user(request)
    if user is None:
        return None, None, unauthorized()
    service = await store.get_service(requested_service_id)
    if service is None or service["user_id"] != user["id"]:
        return None, None, not_found("service not found")
    return service, None, None


async def _resolve_team_target(request: web.Request) -> TeamTargetResolution:
    """Resolve and authorize a managed Team instance under the shared `/p` route."""
    requested_id = request.match_info["service_id"]
    team_store = request.app[KEY_TEAM_STORE]
    instance = await team_store.get_runtime_instance_for_proxy(requested_id)
    if instance is None:
        return TeamTargetResolution(matched=False)

    team_id = str(instance["team_id"])
    grant: TeamProxyGrant
    raw_authorization = request.headers.get("Authorization")
    if raw_authorization is not None:
        raw_token = bearer_token(request)
        if raw_token is None:
            return TeamTargetResolution(matched=True, error=_team_proxy_unauthorized())
        token_hash = sha256_digest(raw_token)
        if is_iam_credential_token(raw_token):
            credential = await team_store.authenticate_iam(token_hash, datetime.now(UTC))
            if credential is None:
                return TeamTargetResolution(matched=True, error=_team_proxy_unauthorized())
            if str(credential["team_id"]) != team_id:
                return TeamTargetResolution(matched=True, error=not_found("proxy target not found"))
            if "tasks:read" not in credential["permissions"]:
                return TeamTargetResolution(
                    matched=True,
                    error=forbidden("tasks:read is required for Team Podium access"),
                )
            grant = TeamProxyGrant(
                kind="iam",
                team_id=team_id,
                token_hash=token_hash,
                credential_id=str(credential["credential_id"]),
                permissions=frozenset(credential["permissions"]),
            )
        else:
            user = await current_bearer_user(request)
            if user is None:
                return TeamTargetResolution(matched=True, error=_team_proxy_unauthorized())
            role = await team_store.membership_role(team_id, user["id"])
            if role is None:
                return TeamTargetResolution(matched=True, error=not_found("proxy target not found"))
            grant = TeamProxyGrant(
                kind="app",
                team_id=team_id,
                user_id=user["id"],
                token_hash=token_hash,
                permissions=_TEAM_OWNER_PERMISSIONS
                if role == "owner"
                else _TEAM_MEMBER_PERMISSIONS,
            )
    else:
        user = await current_web_user(request)
        if user is None:
            return TeamTargetResolution(matched=True, error=unauthorized())
        role = await team_store.membership_role(team_id, user["id"])
        if role is None:
            return TeamTargetResolution(matched=True, error=not_found("proxy target not found"))
        raw_token = session_token(request)
        assert raw_token is not None
        grant = TeamProxyGrant(
            kind="web",
            team_id=team_id,
            user_id=user["id"],
            token_hash=sha256_digest(raw_token),
            permissions=_TEAM_OWNER_PERMISSIONS if role == "owner" else _TEAM_MEMBER_PERMISSIONS,
        )

    connection = None
    if (
        instance["state"] == "ready"
        and instance["admission_state"] != "stopped"
        and instance["boot_id"] is not None
    ):
        connection = await request.app[KEY_TEAM_RUNTIME_PROXY].resolve(team_id, requested_id)
    return TeamTargetResolution(
        matched=True,
        target=TeamProxyTarget(
            team_id=team_id,
            instance_id=requested_id,
            connection=connection,
            grant=grant,
        ),
    )


async def _team_grant_is_valid(
    request: web.Request, grant: TeamProxyGrant, required_permission: str | None = None
) -> bool:
    """Recheck an open Team WebSocket against current membership or IAM state."""
    if grant.token_hash is None:
        return False
    if grant.kind == "iam":
        credential = await request.app[KEY_TEAM_STORE].authenticate_iam(
            grant.token_hash, datetime.now(UTC)
        )
        return bool(
            credential is not None
            and str(credential["credential_id"]) == grant.credential_id
            and str(credential["team_id"]) == grant.team_id
            and "tasks:read" in credential["permissions"]
            and (required_permission is None or required_permission in credential["permissions"])
        )
    store = request.app[KEY_STORE]
    if grant.kind == "web":
        user = await store.get_user_by_web_session(grant.token_hash, now_ts())
    else:
        user = await store.get_user_by_app_token(grant.token_hash, now_ts())
    if user is None or user["id"] != grant.user_id:
        return False
    role = await request.app[KEY_TEAM_STORE].membership_role(grant.team_id, user["id"])
    if role is None:
        return False
    current_permissions = _TEAM_OWNER_PERMISSIONS if role == "owner" else _TEAM_MEMBER_PERMISSIONS
    return required_permission is None or required_permission in current_permissions


async def _wait_for_invalid_team_grant(
    request: web.Request,
    grant: TeamProxyGrant,
    required_permission: str | None = None,
) -> None:
    while True:
        await asyncio.sleep(TEAM_ACCESS_RECHECK_SECONDS)
        if not await _team_grant_is_valid(request, grant, required_permission):
            return


def _proxy_unauthorized() -> web.Response:
    response = unauthorized("a valid client token is required")
    response.headers["WWW-Authenticate"] = 'Bearer realm="conductor-proxy"'
    return response


def _team_proxy_unauthorized() -> web.Response:
    response = unauthorized("a valid Team member or IAM credential is required")
    response.headers["WWW-Authenticate"] = 'Bearer realm="conductor-team-proxy"'
    return response


def _tunnel_for(request: web.Request, service_id: str) -> TunnelSession | None:
    """The live tunnel of a service, or None while the service is offline."""
    return request.app[KEY_TUNNELS].get(service_id)


def _ws_origin_allowed(request: web.Request) -> bool:
    """§4: a browser WebSocket handshake (session cookie) must originate from the site."""
    if not request.cookies.get(SESSION_COOKIE_NAME):
        return True  # native clients authenticate with a client token
    origin = request.headers.get("Origin")
    return origin is not None and same_origin(origin, request.app[KEY_CONFIG].public_url)


def _request_start_headers(request: web.Request) -> dict[str, Any]:
    """The whitelisted request headers for the request_start frame (§7.2).

    Repeated headers keep their order as a list; everything else — Host,
    Cookie, Authorization, forwarding headers, hop-by-hop headers — is
    simply not taken from the client request.
    """
    headers: dict[str, Any] = {}
    for name in FORWARDED_REQUEST_HEADERS:
        values = request.headers.getall(name, [])
        if values:
            headers[name] = values[0] if len(values) == 1 else list(values)
    return headers


def _rewrite_location(location: str, client_path: str, service_id: str) -> str:
    """Step two of the Location rewrite (§7.2).

    The connector already turned local-address absolute URLs into local
    paths, so anything with a scheme or authority points at another host and
    is refused (502 upstream_error). Relative references resolve against the
    client's request path; the result gets the `/p/{service_id}` prefix and
    must land on a §4-allowed path.
    """
    parts = urlsplit(location)
    if parts.scheme or parts.netloc:
        raise LocationRewriteError("the upstream pointed the redirect at another host")
    resolved = urljoin(client_path, location)
    prefix = f"{SERVICE_PREFIX}{service_id}"
    if not resolved.startswith(f"{prefix}/"):
        resolved = f"{prefix}{resolved}"
    local_part = resolved[len(prefix) :] or "/"
    try:
        validate_local_http_path(local_part)
    except ProtocolError as exc:
        raise LocationRewriteError(str(exc)) from exc
    return resolved


def _abort_client_response(request: web.Request) -> None:
    """Cut the client connection after the response headers already went out.

    A stage timeout or an upstream failure ended the body mid-stream; a
    clean write_eof would look like a complete (but short) body, so the
    transport is closed abruptly instead (§7.2: close the client response).
    """
    transport = request.transport
    if transport is not None:
        with contextlib.suppress(Exception):
            transport.abort()


def _schedule_cancel_frame(session: TunnelSession, flow_id: str) -> None:
    """Ask Podium to stop a flow without delaying credential invalidation."""

    async def send() -> None:
        try:
            await asyncio.wait_for(
                session.send_cancel_frame(flow_id, "client_disconnected"),
                CANCEL_FRAME_TIMEOUT_SECONDS,
            )
        except asyncio.CancelledError:
            pass
        except Exception:
            pass

    asyncio.create_task(send())


# ---- the /connect/v1 tunnel endpoint -----------------------------------------


async def handle_connect(request: web.Request) -> web.StreamResponse:
    """WS /connect/v1: the podium's outbound tunnel with reverse-token auth (§7.1)."""
    raw_token = bearer_token(request)
    device = await bearer_reverse_device(request)
    if device is None:
        return unauthorized("a valid reverse token is required")
    store = request.app[KEY_STORE]
    service = await store.get_service_by_device(device["id"])
    if service is None:
        return unauthorized("the device has no registered service")
    service_id = service["id"]

    # autoping off so returned pongs stay visible to the liveness rule; the
    # receive cap is unlimited because ws_data payloads can reach the
    # announced maximum (§7.2: never the HTTP limits here).
    ws = web.WebSocketResponse(autoping=False, max_msg_size=0)
    await ws.prepare(request)
    session = TunnelSession(ws, service_id)
    try:
        announced = await asyncio.wait_for(
            session.exchange_hello(service_id), tunnel_module.DEAD_CONNECTION_SECONDS
        )
    except TimeoutError:
        with contextlib.suppress(Exception):
            await ws.close()
        return ws
    except ProtocolError as exc:
        logger.info("refusing tunnel handshake for service %s: %s", service_id, exc.message)
        with contextlib.suppress(Exception):
            await ws.close(code=1002, message=exc.message[:120].encode("utf-8"))
        return ws
    session.websocket_max_message_bytes = announced

    async with request.app[KEY_DEVICE_LOCKS].hold(device["id"]):
        current = await store.get_device_by_token_hash(sha256_digest(raw_token or ""))
        current_service = (
            await store.get_service_by_device(device["id"]) if current is not None else None
        )
        if (
            current is None
            or current["id"] != device["id"]
            or current_service is None
            or current_service["id"] != service_id
        ):
            with contextlib.suppress(Exception):
                await ws.close(code=1008, message=b"reverse token revoked")
            return ws
        replaced = request.app[KEY_PRESENCE].mark_online(service_id, ws)
        request.app[KEY_TUNNELS][service_id] = session
        await store.touch_service_last_seen(service_id, now_ts())
        if replaced is not None and not replaced.closed:
            # §7.1: a new connection for the same service replaces the old one;
            # the old session's cleanup aborts its in-flight requests.
            with contextlib.suppress(Exception):
                await replaced.close()
    logger.info("service %s connected through the tunnel", service_id)
    try:
        await session.run()
    finally:
        request.app[KEY_PRESENCE].mark_offline(service_id, ws)
        tunnels = request.app[KEY_TUNNELS]
        if tunnels.get(service_id) is session:
            del tunnels[service_id]
        logger.info("service %s disconnected from the tunnel", service_id)
    return ws


# ---- the per-service proxy routes --------------------------------------------


async def handle_service_root(request: web.Request) -> web.Response:
    """GET /p/{id}: the documented redirect to the service's musical entry (§4).

    Same rules as the proxied routes: unauthenticated answers 401 and an
    unknown or foreign service answers 404 (design doc §4), so the entry
    point cannot probe service ids either.
    """
    team = await _resolve_team_target(request)
    if team.matched:
        if team.error is not None:
            return team.error
        assert team.target is not None
        raise web.HTTPFound(f"{SERVICE_PREFIX}{team.target.instance_id}/web/")
    service, _grant, error = await _resolve_service(request)
    if error is not None:
        return error
    raise web.HTTPFound(f"{SERVICE_PREFIX}{service['id']}/web/")


async def handle_service_web_root(request: web.Request) -> web.Response:
    """GET /p/{id}/web without the trailing slash: the same redirect as /p/{id}.

    The relative asset URLs of the musical build resolve against the page
    URL's directory, so the slash-less form must not serve index.html itself
    (the assets would resolve one level too high); it redirects like the
    documented entry point instead (design doc §4).
    """
    team = await _resolve_team_target(request)
    if team.matched:
        if team.error is not None:
            return team.error
        assert team.target is not None
        raise web.HTTPFound(f"{SERVICE_PREFIX}{team.target.instance_id}/web/")
    service, _grant, error = await _resolve_service(request)
    if error is not None:
        return error
    raise web.HTTPFound(f"{SERVICE_PREFIX}{service['id']}/web/")


async def handle_proxy_static(request: web.Request) -> web.StreamResponse:
    """GET/HEAD /p/{id}/web/{tail}: musical static files through the tunnel."""
    return await _proxy_http(request, f"/web/{request.match_info['tail']}")


async def handle_proxy_api(request: web.Request) -> web.StreamResponse:
    """All public methods on /p/{id}/api/{tail}: podium's public API through the tunnel."""
    tail = request.match_info["tail"]
    if tail.startswith(("internal/", "conductor/", "managed/")):
        # §4: the internal execution API and the podium-local management API
        # are never reachable through the proxy.
        return forbidden("this endpoint is not reachable through the service proxy")
    if request.method not in FORWARDED_API_METHODS:
        raise web.HTTPMethodNotAllowed(request.method, sorted(FORWARDED_API_METHODS))
    return await _proxy_http(request, f"/api/{tail}")


async def handle_proxy_ws_client(request: web.Request) -> web.StreamResponse:
    """GET /p/{id}/ws/client: podium's client WebSocket through the tunnel."""
    return await _proxy_ws(request, "/ws/client")


async def handle_proxy_ws_terminal(request: web.Request) -> web.StreamResponse:
    """GET /p/{id}/ws/terminal: podium's terminal WebSocket through the tunnel."""
    return await _proxy_ws(request, "/ws/terminal")


async def handle_proxy_other(request: web.Request) -> web.Response:
    """Everything else under /p/{id}: refuse /ws/* explicitly, 404 the rest (§4)."""
    tail = request.match_info["tail"]
    if tail == "ws" or tail.startswith("ws/"):
        return forbidden("only /ws/client and /ws/terminal may be used through the service proxy")
    return not_found("service path not found")


# ---- HTTP forwarding ---------------------------------------------------------


async def _proxy_http(request: web.Request, frame_path: str) -> web.StreamResponse:
    """Forward one HTTP exchange over the service's tunnel (design doc §7.2)."""
    team = await _resolve_team_target(request)
    if team.matched:
        if team.error is not None:
            return team.error
        assert team.target is not None
        return await _proxy_team_http(request, frame_path, team.target)
    handler_task = asyncio.current_task()
    assert handler_task is not None
    service, grant, error = await _resolve_service(request)
    if error is not None:
        return error
    service_id = service["id"]
    session = _tunnel_for(request, service_id)
    if session is None:
        return error_response(503, "service_offline", "the service is offline")
    if not session.can_accept():
        return error_response(
            503, "busy", "the service is handling too many requests, try again later"
        )

    query = strip_token_query(request.query_string)
    flow = session.open_http_flow()
    gate = ClientFlowGate() if grant is not None else None
    forwarding_started = False
    registry_id: int | None = None
    if grant is not None:

        async def close_for_invalid_token() -> None:
            response_complete = flow.finished
            if not response_complete:
                flow.mark_dead()
            session.retire_flow(flow)
            if forwarding_started and not response_complete:
                _schedule_cancel_frame(session, flow.flow_id)
            if flow.response_started:
                _abort_client_response(request)
                handler_task.cancel()

        async def invalidate_flow() -> None:
            assert gate is not None
            await gate.invalidate(close_for_invalid_token)

        registry_id = await request.app[KEY_CLIENT_FLOWS].register(
            token_hash=grant.token_hash,
            pat_hash=grant.pat_hash,
            service_id=grant.service_id,
            expires_at=grant.expires_at,
            close=invalidate_flow,
        )
        if not await request.app[KEY_STORE].client_token_is_valid(grant.token_hash, now_ts()):
            await request.app[KEY_CLIENT_FLOWS].disconnect_token(grant.token_hash)
            return _proxy_unauthorized()

    async def send_request_start() -> None:
        nonlocal forwarding_started
        await session.send_frame(
            {
                "v": PROTOCOL_VERSION,
                "id": flow.flow_id,
                "type": "request_start",
                "method": request.method,
                "path": frame_path,
                "query": query,
                "headers": _request_start_headers(request),
            }
        )
        forwarding_started = True

    try:
        if gate is None:
            await send_request_start()
        elif not await gate.run(send_request_start):
            return _proxy_unauthorized()
    except Exception:
        # The tunnel died between the presence check and the first frame.
        session.retire_flow(flow)
        if registry_id is not None:
            await request.app[KEY_CLIENT_FLOWS].unregister(registry_id)
        return error_response(503, "service_offline", "the service connection was lost")
    # Started only after request_start is out: the podium rejects body
    # frames for an id it has not seen yet.
    producer = asyncio.create_task(_pump_request_body(request, session, flow, gate))
    try:
        return await _consume_response(request, session, flow, service_id)
    finally:
        if registry_id is not None:
            await request.app[KEY_CLIENT_FLOWS].unregister(registry_id)
        producer.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await producer
        if not flow.finished:
            # The handler ends without a completed response: the client went
            # away (or its request collapsed) — tell the podium to stop.
            with contextlib.suppress(Exception):
                await session.send_cancel(flow, "client_disconnected")


async def _pump_request_body(
    request: web.Request,
    session: TunnelSession,
    flow: Any,
    gate: ClientFlowGate | None,
) -> None:
    """Stream the client request body as request_data frames, then request_end (§7.2).

    The request-body stage timer (§7.2: 120 s without a new chunk) is armed
    here; a stalled client cancels the flow and signals the consumer, which
    still owns the client response. Sending suspends on the tunnel's own
    backpressure, so the client upload throttles against the podium's read
    pace instead of buffering without bound.
    """
    stage_deadline = time.monotonic() + tunnel_module.STAGE_TIMEOUT_SECONDS
    try:
        content = request.content
        while True:
            remaining = stage_deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            chunk = await asyncio.wait_for(content.read(REQUEST_CHUNK_BYTES), remaining)
            if not chunk:
                break
            if flow.finished:
                return  # the response already came back; no need to upload more

            async def send_data(data: bytes = chunk) -> None:
                await session.send_frame(
                    {"v": PROTOCOL_VERSION, "id": flow.flow_id, "type": "request_data"},
                    data,
                )

            if gate is None:
                await send_data()
            elif not await gate.run(send_data):
                return
            stage_deadline = time.monotonic() + tunnel_module.STAGE_TIMEOUT_SECONDS
        if flow.finished:
            return

        async def send_end() -> None:
            await session.send_frame(
                {"v": PROTOCOL_VERSION, "id": flow.flow_id, "type": "request_end"}
            )

        if gate is None:
            await send_end()
        elif not await gate.run(send_end):
            return
        flow.deadline = (
            time.monotonic() + tunnel_module.STAGE_TIMEOUT_SECONDS
        )  # arm the response_start wait
    except asyncio.CancelledError:
        raise
    except TimeoutError:
        if not flow.finished:
            flow.push_timeout()
            with contextlib.suppress(Exception):
                await session.send_cancel(flow, "upstream_timeout")
    except Exception:
        # A dead tunnel surfaces here as ConnectionError; the response side
        # learns about it through the session shutdown's terminal events.
        logger.debug("request body pump for %s stopped on a dead channel", flow.flow_id)


async def _consume_response(
    request: web.Request, session: TunnelSession, flow: Any, service_id: str
) -> web.StreamResponse:
    """Wait for response_start and stream the body to the client (§7.2)."""
    event = await flow.wait_event()
    if event is None:
        # response_start never arrived within the stage timeout (§7.2: 504).
        with contextlib.suppress(Exception):
            await session.send_cancel(flow, "upstream_timeout")
        return error_response(504, "upstream_timeout", "the service did not answer in time")
    kind = event[0]
    if kind == "error":
        status, code, message = frame_error_response(event[1], event[2])
        return error_response(status, code, message)
    if kind == "timeout":
        return error_response(504, "upstream_timeout", "the service did not answer in time")
    if kind == "session_dead":
        return error_response(503, "service_offline", "the service connection was lost")
    if kind != "start":  # unreachable via the dispatch guards; defensive
        return error_response(502, "upstream_error", "the service sent an invalid response")

    status, raw_headers = event[1], event[2]
    headers = filter_response_headers(raw_headers)
    try:
        # The filter keeps the upstream header spelling, so the redirect
        # target is matched case-insensitively (§7.2: a foreign-host
        # Location must answer 502 whatever casing it arrived in). Repeated
        # headers arrive as string arrays and every element is rewritten.
        for name in [name for name in headers if name.lower() == "location"]:
            value = headers[name]
            if isinstance(value, list):
                headers[name] = [
                    _rewrite_location(item, request.path, service_id) for item in value
                ]
            else:
                headers[name] = _rewrite_location(value, request.path, service_id)
    except LocationRewriteError as exc:
        with contextlib.suppress(Exception):
            await session.send_cancel(flow, "upstream_timeout")
        return error_response(502, "upstream_error", str(exc))

    if request.method == "HEAD" or status in (204, 304):
        # §7.2: these never carry a body; the podium side guarantees it too.
        # The podium's response_end still has to be consumed (a retired flow
        # receiving its end frame would otherwise count as a frame-contract
        # breach and tear the whole tunnel down), so wait for it before
        # answering the client.
        while True:
            event = await flow.wait_event()
            if event is None:
                with contextlib.suppress(Exception):
                    await session.send_cancel(flow, "upstream_timeout")
                return error_response(504, "upstream_timeout", "the service did not answer in time")
            kind = event[0]
            if kind == "end":
                break
            if kind == "data":
                continue  # §7.2 guarantees none for these statuses; drop it
            if kind == "error":
                error_status, code, message = frame_error_response(event[1], event[2])
                return error_response(error_status, code, message)
            if kind == "timeout":
                with contextlib.suppress(Exception):
                    await session.send_cancel(flow, "upstream_timeout")
                return error_response(504, "upstream_timeout", "the service did not answer in time")
            # overflow cannot happen here (no body is pending for these
            # statuses); session_dead and any surprise cut the answer.
            return error_response(503, "service_offline", "the service connection was lost")
        return web.Response(status=status, headers=headers, body=b"")

    response = web.StreamResponse(status=status)
    for name, value in headers.items():
        values = value if isinstance(value, list) else [value]
        for item in values:
            response.headers.add(name, item)
    await response.prepare(request)
    while True:
        event = await flow.wait_event()
        if event is None:
            # The body stalled mid-stream (§7.2): the headers are out, so
            # the stream is cut instead of answering 504.
            with contextlib.suppress(Exception):
                await session.send_cancel(flow, "upstream_timeout")
            _abort_client_response(request)
            return response
        kind = event[0]
        if kind == "data":
            chunk = event[1]
            try:
                await response.write(chunk)
            except (ConnectionError, RuntimeError):
                return response  # client went away; the caller's finally cancels
            flow.progress(len(chunk))
        elif kind == "end":
            break
        elif kind == "overflow":
            # The client stopped consuming: the flow is already abandoned
            # (cancel sent, podium stopping), the headers are out, so the
            # client stream is simply cut.
            _abort_client_response(request)
            return response
        else:
            # error / timeout / session_dead after the headers went out:
            # only the stream can still be terminated (§7.2).
            if kind == "timeout":
                with contextlib.suppress(Exception):
                    await session.send_cancel(flow, "upstream_timeout")
            _abort_client_response(request)
            return response
    with contextlib.suppress((ConnectionError, RuntimeError)):
        await response.write_eof()
    return response


# ---- managed Team instance forwarding ---------------------------------------


def _path_at_or_below(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(f"{prefix}/")


def _team_proxy_operation(frame_path: str, method: str) -> TeamProxyOperation:
    """Classify every Team Podium request; unknown writes are denied."""
    if method in {"GET", "HEAD"}:
        return TeamProxyOperation("allow", "tasks:read")

    segments = frame_path.split("/")
    if (
        method == "POST"
        and len(segments) == 6
        and segments[1:3] == ["api", "sessions"]
        and segments[4:] == ["fs", "download"]
    ):
        return TeamProxyOperation("allow", personal_member_only=True)

    if _path_at_or_below(frame_path, "/api/sessions"):
        return TeamProxyOperation("gateway")

    if _path_at_or_below(frame_path, "/api/opened-sessions") or frame_path == "/api/fs/download":
        return TeamProxyOperation("allow", personal_member_only=True)

    if frame_path == "/api/uploads":
        return TeamProxyOperation("allow", "tasks:create")

    configurable_prefixes = (
        "/api/agents-md",
        "/api/skills",
        "/api/settings/webroot",
        "/api/sync",
        "/api/templates",
        "/api/custom-skins",
        "/api/mcp-servers",
    )
    if any(_path_at_or_below(frame_path, prefix) for prefix in configurable_prefixes):
        return TeamProxyOperation("allow", "config:write")

    return TeamProxyOperation("deny")


def _direct_request_headers(request: web.Request) -> list[tuple[str, str]]:
    headers: list[tuple[str, str]] = []
    for name in FORWARDED_REQUEST_HEADERS:
        headers.extend((name, value) for value in request.headers.getall(name, []))
    return headers


async def _proxy_team_http(
    request: web.Request, frame_path: str, target: TeamProxyTarget
) -> web.StreamResponse:
    """Forward an authorized Team HTTP request directly to its managed instance."""
    operation = _team_proxy_operation(frame_path, request.method)
    if operation.action == "gateway":
        return error_response(
            403,
            "team_gateway_required",
            "Team session and task writes must use the Team API gateway",
        )
    if operation.action == "deny":
        return error_response(
            403,
            "team_proxy_write_not_allowed",
            "this write is not available through the Team Podium proxy",
        )
    if operation.personal_member_only and target.grant.kind == "iam":
        return error_response(
            403,
            "team_proxy_read_only",
            "Team IAM observation credentials cannot send proxy writes",
        )
    if (
        operation.required_permission is not None
        and operation.required_permission not in target.grant.permissions
    ):
        return forbidden(f"{operation.required_permission} is required for this Team operation")
    if target.connection is None:
        return error_response(503, "service_offline", "the Team Podium instance is offline")

    query = strip_token_query(request.query_string)
    url = f"{target.connection.base_url.rstrip('/')}{frame_path}"
    if query:
        url = f"{url}?{query}"

    async def request_body():  # type: ignore[no-untyped-def]
        async for chunk in request.content.iter_chunked(REQUEST_CHUNK_BYTES):
            yield chunk

    invalid_task = asyncio.create_task(
        _wait_for_invalid_team_grant(
            request,
            target.grant,
            operation.required_permission,
        )
    )
    upstream_task = asyncio.create_task(
        request.app[KEY_TEAM_RUNTIME_PROXY]
        .session()
        .request(
            request.method,
            url,
            headers=_direct_request_headers(request),
            data=request_body() if request.can_read_body else None,
            allow_redirects=False,
        )
    )
    try:
        completed, _pending = await asyncio.wait(
            {upstream_task, invalid_task}, return_when=asyncio.FIRST_COMPLETED
        )
        if invalid_task in completed:
            upstream_task.cancel()
            await asyncio.gather(upstream_task, return_exceptions=True)
            return _team_proxy_unauthorized()
        upstream = upstream_task.result()
    except TimeoutError:
        invalid_task.cancel()
        await asyncio.gather(invalid_task, return_exceptions=True)
        return error_response(504, "upstream_timeout", "the Team Podium request timed out")
    except aiohttp.ClientError:
        invalid_task.cancel()
        await asyncio.gather(invalid_task, return_exceptions=True)
        return error_response(503, "service_offline", "the Team Podium instance connection failed")
    except asyncio.CancelledError:
        upstream_task.cancel()
        invalid_task.cancel()
        await asyncio.gather(upstream_task, invalid_task, return_exceptions=True)
        raise

    response: web.StreamResponse | None = None
    try:
        repeated_headers = {
            name: upstream.headers.getall(name)
            for name in upstream.headers
            if name.lower() != "set-cookie"
        }
        filtered = filter_response_headers(repeated_headers)
        location_name = next((name for name in filtered if name.lower() == "location"), None)
        if location_name is not None:
            values = filtered[location_name]
            locations = values if isinstance(values, list) else [values]
            try:
                rewritten = [
                    _rewrite_location(value, request.path, target.instance_id)
                    for value in locations
                ]
            except LocationRewriteError:
                return error_response(502, "upstream_error", "the upstream redirect is invalid")
            filtered[location_name] = rewritten if isinstance(values, list) else rewritten[0]

        response = web.StreamResponse(status=upstream.status)
        for name, value in filtered.items():
            for item in value if isinstance(value, list) else [value]:
                response.headers.add(name, item)
        await response.prepare(request)
        if request.method != "HEAD":
            while True:
                read_task = asyncio.create_task(upstream.content.read(REQUEST_CHUNK_BYTES))
                completed, _pending = await asyncio.wait(
                    {read_task, invalid_task}, return_when=asyncio.FIRST_COMPLETED
                )
                if invalid_task in completed:
                    read_task.cancel()
                    await asyncio.gather(read_task, return_exceptions=True)
                    upstream.close()
                    _abort_client_response(request)
                    return response
                chunk = read_task.result()
                if not chunk:
                    break
                await response.write(chunk)
        await response.write_eof()
        return response
    except (aiohttp.ClientError, ConnectionError, RuntimeError):
        if response is None or not response.prepared:
            return error_response(502, "upstream_error", "the Team Podium response failed")
        _abort_client_response(request)
        return response
    finally:
        invalid_task.cancel()
        await asyncio.gather(invalid_task, return_exceptions=True)
        upstream.close()


async def _proxy_team_ws(
    request: web.Request, local_path: str, target: TeamProxyTarget
) -> web.StreamResponse:
    """Relay `/ws/client` frames between an authorized client and one managed instance."""
    if local_path != "/ws/client":
        return forbidden("Team Podium terminal access is not available through the proxy")
    if not _ws_origin_allowed(request):
        return forbidden("websocket connections must come from the conductor site")
    if target.connection is None:
        return error_response(503, "service_offline", "the Team Podium instance is offline")

    query = strip_token_query(request.query_string)
    url = f"{target.connection.base_url.rstrip('/')}{local_path}"
    if query:
        url = f"{url}?{query}"
    offered_values = request.headers.getall("Sec-WebSocket-Protocol", [])
    offered = tuple(_offered_protocols(offered_values))
    try:
        upstream = (
            await request.app[KEY_TEAM_RUNTIME_PROXY]
            .session()
            .ws_connect(
                url,
                protocols=offered,
                autoping=True,
                max_msg_size=0,
            )
        )
    except TimeoutError:
        return error_response(
            504, "upstream_timeout", "the Team Podium websocket handshake timed out"
        )
    except aiohttp.ClientError:
        return error_response(503, "service_offline", "the Team Podium websocket connection failed")

    selected = upstream.protocol if upstream.protocol in offered else None
    client_ws = web.WebSocketResponse(
        autoping=True,
        max_msg_size=0,
        protocols=(selected,) if selected else (),
    )
    await client_ws.prepare(request)

    async def client_to_upstream() -> None:
        while True:
            message = await client_ws.receive()
            if message.type == web.WSMsgType.TEXT:
                await upstream.send_str(message.data)
            elif message.type == web.WSMsgType.BINARY:
                await upstream.send_bytes(message.data)
            elif message.type == web.WSMsgType.CLOSE:
                code = message.data if isinstance(message.data, int) else 1000
                await upstream.close(code=code, message=(message.extra or "").encode("utf-8"))
                return
            elif message.type in (
                web.WSMsgType.CLOSING,
                web.WSMsgType.CLOSED,
                web.WSMsgType.ERROR,
            ):
                return

    async def upstream_to_client() -> None:
        while True:
            message = await upstream.receive()
            if message.type == aiohttp.WSMsgType.TEXT:
                await client_ws.send_str(message.data)
            elif message.type == aiohttp.WSMsgType.BINARY:
                await client_ws.send_bytes(message.data)
            elif message.type == aiohttp.WSMsgType.CLOSE:
                code = message.data if isinstance(message.data, int) else 1000
                await client_ws.close(code=code, message=(message.extra or "").encode("utf-8"))
                return
            elif message.type in (
                aiohttp.WSMsgType.CLOSING,
                aiohttp.WSMsgType.CLOSED,
                aiohttp.WSMsgType.ERROR,
            ):
                return

    async def authorization_monitor() -> None:
        await _wait_for_invalid_team_grant(request, target.grant, "tasks:read")
        await client_ws.close(code=1008, message=b"Team proxy access expired or revoked")
        await upstream.close(code=1008, message=b"Team proxy access expired or revoked")

    tasks = {
        asyncio.create_task(client_to_upstream()),
        asyncio.create_task(upstream_to_client()),
        asyncio.create_task(authorization_monitor()),
    }
    try:
        _done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if not client_ws.closed:
            await client_ws.close()
        if not upstream.closed:
            await upstream.close()
    return client_ws


# ---- WebSocket forwarding ----------------------------------------------------


async def _proxy_ws(request: web.Request, local_path: str) -> web.StreamResponse:
    """Forward a client WebSocket over the service's tunnel (design doc §7.2)."""
    team = await _resolve_team_target(request)
    if team.matched:
        if team.error is not None:
            return team.error
        assert team.target is not None
        return await _proxy_team_ws(request, local_path, team.target)
    handler_task = asyncio.current_task()
    assert handler_task is not None
    service, grant, error = await _resolve_service(request)
    if error is not None:
        return error
    service_id = service["id"]
    if not _ws_origin_allowed(request):
        return forbidden("websocket connections must come from the conductor site")
    session = _tunnel_for(request, service_id)
    if session is None:
        return error_response(503, "service_offline", "the service is offline")
    if not session.can_accept():
        return error_response(
            503, "busy", "the service is handling too many requests, try again later"
        )

    announced = session.websocket_max_message_bytes
    offered = request.headers.getall("Sec-WebSocket-Protocol", [])
    flow = session.open_ws_flow()
    gate = ClientFlowGate() if grant is not None else None
    forwarding_started = False
    revoked_event = asyncio.Event()
    registry_id: int | None = None
    if grant is not None:

        async def close_for_invalid_token() -> None:
            handler_was_cancelled = handler_task.cancelling() > 0
            was_finished = flow.finished
            flow.finished = True
            flow.resolve_failed("client_token_invalid", "client token expired or revoked")
            session.retire_flow(flow)
            revoked_event.set()
            await flow.stop_writer()
            if flow.client_ws is not None and not handler_was_cancelled:
                handler_task.cancel()
            if forwarding_started and not was_finished:
                _schedule_cancel_frame(session, flow.flow_id)

        async def invalidate_flow() -> None:
            assert gate is not None
            await gate.invalidate(close_for_invalid_token)

        registry_id = await request.app[KEY_CLIENT_FLOWS].register(
            token_hash=grant.token_hash,
            pat_hash=grant.pat_hash,
            service_id=grant.service_id,
            expires_at=grant.expires_at,
            close=invalidate_flow,
        )
        if not await request.app[KEY_STORE].client_token_is_valid(grant.token_hash, now_ts()):
            await request.app[KEY_CLIENT_FLOWS].disconnect_token(grant.token_hash)
            return _proxy_unauthorized()

    async def send_ws_open() -> None:
        nonlocal forwarding_started
        await session.send_frame(
            {
                "v": PROTOCOL_VERSION,
                "id": flow.flow_id,
                "type": "ws_open",
                "path": local_path,
                "query": strip_token_query(request.query_string),
                # §7.2: the only forwarded ws_open header.
                "headers": {"Sec-WebSocket-Protocol": offered} if offered else {},
            }
        )
        forwarding_started = True

    try:
        if gate is None:
            await send_ws_open()
        elif not await gate.run(send_ws_open):
            return _proxy_unauthorized()
    except Exception:
        session.retire_flow(flow)
        if registry_id is not None:
            await request.app[KEY_CLIENT_FLOWS].unregister(registry_id)
        return error_response(503, "service_offline", "the service connection was lost")
    try:
        outcome = await flow.wait_handshake()
    except TimeoutError:
        # §7.2: 20 s after ws_open without ws_ready the handshake answers 504.
        with contextlib.suppress(Exception):
            await session.send_cancel(flow, "upstream_timeout")
        if registry_id is not None:
            await request.app[KEY_CLIENT_FLOWS].unregister(registry_id)
        return error_response(
            504,
            "upstream_timeout",
            "the service did not complete the websocket handshake in time",
        )
    if outcome[0] == "failed":
        if outcome[1] == "client_token_invalid":
            if registry_id is not None:
                await request.app[KEY_CLIENT_FLOWS].unregister(registry_id)
            return _proxy_unauthorized()
        status, code, message = frame_error_response(outcome[1], outcome[2])
        if registry_id is not None:
            await request.app[KEY_CLIENT_FLOWS].unregister(registry_id)
        return error_response(status, code, message)
    subprotocol = outcome[1]
    if subprotocol is not None and subprotocol not in _offered_protocols(offered):
        subprotocol = None  # §7.2: only reply with a protocol the client offered
    # §7.2: only after ws_ready does the conductor complete the client
    # handshake, with exactly the protocol the podium selected. The transport
    # limit mirrors the podium connector's own dial allowance; aiohttp closes
    # oversized messages with 1009 by itself, and the pump below re-checks
    # with the exact announced maximum for the headroom band.
    client_ws = web.WebSocketResponse(
        autoping=True,
        max_msg_size=(announced + WS_MESSAGE_HEADROOM_BYTES) if announced is not None else 0,
        protocols=(subprotocol,) if subprotocol else (),
    )
    flow.client_ws = client_ws
    try:
        if revoked_event.is_set():
            raise asyncio.CancelledError
        await client_ws.prepare(request)
        if revoked_event.is_set() or not flow.start_writer():
            raise asyncio.CancelledError
        flow.arm_remote_close(handler_task)
        # receive() instead of `async for`: aiohttp's iterator swallows the
        # CLOSE message (StopAsyncIteration), which would hide the close
        # code the client used (§7.2 keeps close codes).
        while True:
            msg = await client_ws.receive()
            if msg.type in (web.WSMsgType.TEXT, web.WSMsgType.BINARY):
                payload = msg.data.encode("utf-8") if msg.type == web.WSMsgType.TEXT else msg.data
                if announced is not None and len(payload) > announced:
                    # §7.2: over the announced maximum the client socket
                    # closes with 1009 and the podium flow is dropped.
                    # send_cancel retires the flow itself.
                    with contextlib.suppress(Exception):
                        await session.send_cancel(flow, "client_disconnected")
                    with contextlib.suppress(Exception):
                        await client_ws.close(code=1009, message=b"message too big")
                    break
                if flow.finished or flow.remote_closed:
                    break

                opcode = "text" if msg.type == web.WSMsgType.TEXT else "binary"

                async def send_ws_data(data: bytes = payload, message_opcode: str = opcode) -> None:
                    await session.send_frame(
                        {
                            "v": PROTOCOL_VERSION,
                            "id": flow.flow_id,
                            "type": "ws_data",
                            "opcode": message_opcode,
                            "direction": "to_podium",
                        },
                        data,
                    )

                if gate is None:
                    await send_ws_data()
                elif not await gate.run(send_ws_data):
                    if revoked_event.is_set():
                        with contextlib.suppress(Exception):
                            await client_ws.close(
                                code=1008, message=b"client token expired or revoked"
                            )
                    break
            elif msg.type == web.WSMsgType.CLOSE:
                # A real close frame: its code travels to the podium (§7.2
                # keeps close codes). Codes without meaning on the wire
                # (none given / abnormal) and flows the podium already
                # ended fall back to cancel; abrupt drops use cancel too.
                if (
                    isinstance(msg.data, int)
                    and msg.data not in (1005, 1006)
                    and not flow.finished
                    and not flow.remote_closed
                ):

                    async def send_ws_close(
                        code: int = msg.data, reason: str = msg.extra or ""
                    ) -> None:
                        await session.send_frame(
                            {
                                "v": PROTOCOL_VERSION,
                                "id": flow.flow_id,
                                "type": "ws_close",
                                "code": code,
                                "reason": reason,
                            }
                        )

                    with contextlib.suppress(Exception):
                        sent = (
                            await send_ws_close() if gate is None else await gate.run(send_ws_close)
                        )
                        if sent is not False:
                            flow.finished = True
                            session.retire_flow(flow)
                            await flow.stop_writer()
                break
            elif msg.type in (web.WSMsgType.CLOSING, web.WSMsgType.CLOSED, web.WSMsgType.ERROR):
                break
            # PING/PONG are answered or swallowed by aiohttp (autoping).
    except asyncio.CancelledError:
        if revoked_event.is_set():
            if not client_ws.prepared:
                return _proxy_unauthorized()
            with contextlib.suppress(Exception):
                await client_ws.close(code=1008, message=b"client token expired or revoked")
        elif (remote_close := flow.consume_remote_close_wake(handler_task)) is not None:
            code, reason = remote_close
            try:
                await client_ws.close(code=code, message=reason[:120].encode("utf-8"))
            except asyncio.CancelledError:
                if not revoked_event.is_set():
                    raise
                with contextlib.suppress(Exception):
                    await client_ws.close(code=1008, message=b"client token expired or revoked")
            flow.finished = True
            session.retire_flow(flow)
        else:
            raise
    finally:
        flow.disarm_remote_close(handler_task)
        if registry_id is not None:
            await request.app[KEY_CLIENT_FLOWS].unregister(registry_id)
        if not flow.finished:
            if flow.remote_closed:
                flow.finished = True
                session.retire_flow(flow)
            else:
                with contextlib.suppress(Exception):
                    await session.send_cancel(flow, "client_disconnected")
        await flow.stop_writer()
        session.retire_flow(flow)
    return client_ws


def _offered_protocols(offered: list[str]) -> set[str]:
    """The client's Sec-WebSocket-Protocol tokens (comma-separated values allowed)."""
    names: set[str] = set()
    for value in offered:
        for token in value.split(","):
            token = token.strip()
            if token:
                names.add(token)
    return names
