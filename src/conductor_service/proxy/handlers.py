"""The client-facing proxy entry points (design doc §4, §7).

`/connect/v1` authenticates a podium reverse token, performs the hello/ready
handshake, registers the tunnel in presence and the tunnel registry, and
pumps frames until the connection ends (a replacement connection for the
same service closes the previous one).

The `/p/{service_id}/...` routes answer the signed-in account (session
Cookie or service-specific client token) and forward exactly the paths of §4:

- `/p/{id}` redirects to `/p/{id}/web/`; unknown or foreign services answer
  404 everywhere else so one account cannot discover another's services;
- `/web/{tail}` takes GET/HEAD, `/api/{tail}` the public API methods;
  `/api/internal/*` and the podium-local `/api/conductor/*` are refused;
- only `/ws/client` and `/ws/terminal` upgrade to a forwarded WebSocket.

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
from typing import Any
from urllib.parse import urljoin, urlsplit

import asyncpg
from aiohttp import web

from conductor_service.access import KEY_CLIENT_FLOWS, KEY_DEVICE_LOCKS, ClientFlowGate
from conductor_service.api.common import (
    SESSION_COOKIE_NAME,
    bearer_reverse_device,
    bearer_token,
    current_web_user,
)
from conductor_service.config import same_origin
from conductor_service.errors import error_response, forbidden, not_found, unauthorized
from conductor_service.ids import now_ts
from conductor_service.keys import KEY_CONFIG, KEY_PRESENCE, KEY_STORE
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

logger = logging.getLogger(__name__)

# The client body is cut into request_data frames of at most 1 MiB (§7.2).
REQUEST_CHUNK_BYTES = 1024 * 1024
# Frame headroom over the announced WebSocket message limit (header + JSON),
# mirroring what the podium connector dials the tunnel with.
WS_MESSAGE_HEADROOM_BYTES = 64 * 1024
CANCEL_FRAME_TIMEOUT_SECONDS = 1.0

SERVICE_PREFIX = "/p/"


class LocationRewriteError(Exception):
    """The upstream Location cannot be expressed under the service prefix (§7.2: 502)."""


@dataclass(frozen=True)
class ClientGrant:
    """The validated client token attached to one proxy request."""

    token_hash: bytes
    pat_hash: bytes
    service_id: str
    expires_at: str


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


def _proxy_unauthorized() -> web.Response:
    response = unauthorized("a valid client token is required")
    response.headers["WWW-Authenticate"] = 'Bearer realm="conductor-proxy"'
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
    if tail.startswith("internal/") or tail.startswith("conductor/"):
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


# ---- WebSocket forwarding ----------------------------------------------------


async def _proxy_ws(request: web.Request, local_path: str) -> web.StreamResponse:
    """Forward a client WebSocket over the service's tunnel (design doc §7.2)."""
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
        elif (remote_close := flow.ordered_remote_close()) is not None:
            code, reason = remote_close
            handler_task.uncancel()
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
