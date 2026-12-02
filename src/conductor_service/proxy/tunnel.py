"""The podium-facing half of one `/connect/v1` tunnel (design doc §7).

A `TunnelSession` wraps the WebSocket of one podium connection after the
hello/ready handshake and demultiplexes the podium's answer frames to the
client-side handlers that opened flows:

- HTTP: `response_start` / `response_data` / `response_end` land in the
  flow's event queue; the client handler waits there, applies the §7.2
  per-stage idle timeouts and writes the streamed response. A flow whose
  client stops consuming is abandoned at the §7.2 8 MiB pending bound
  (its response is cut and the podium told to stop) — the read loop never
  waits on one flow, so the other in-flight requests keep interleaving.
- WebSocket: `ws_ready` resolves the handshake future. Valid `ws_data`
  messages received while the client handshake is completing are retained,
  then one writer task per flow sends them to the client in order. A slow
  client therefore cannot pause the shared tunnel reader. `ws_close` carries
  the local close code to the client.
- `error` frames end exactly one request: mapped to the §7.2 status table
  while no response headers have been written, otherwise the stream is cut.

Frame-contract violations (unknown frame types, unknown or finished ids,
bad sequences) are fatal for the session: every in-flight request is
terminated, the socket is closed and presence marks the service offline.

Liveness follows §7.1: a ping every 20 seconds (the connector answers
automatically; `autoping` is off here so the returned pongs are visible)
and a watchdog that closes a connection showing no valid traffic for 60
consecutive seconds. All constants are module attributes so tests can
shrink them.

Usage examples:
    session = TunnelSession(ws, service_id)
    announced = await exchange_hello(session, service_id)
    await session.run()          # until the connection ends
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
import uuid
from collections import deque
from typing import Any

from aiohttp import WSMsgType, web

from conductor_service.proxy.protocol import (
    CONNECTION_ID,
    HTTP_DATA_MAX_BYTES,
    PROTOCOL_VERSION,
    ProtocolError,
    decode_frame,
    encode_frame,
    filter_response_headers,
    validate_hello_limit,
)

logger = logging.getLogger(__name__)

# The service_id -> live TunnelSession registry of the running app. It lives
# beside TunnelSession (its value type) to avoid an import cycle with the
# shared keys module; presence stays the listing-side online registry.
KEY_TUNNELS = web.AppKey("tunnels", dict[str, "TunnelSession"])

# §7.2 stage idle timeouts: 120 s without progress in the request-body stage,
# before response_start, or between response chunks; 20 s for the ws_open
# handshake window.
STAGE_TIMEOUT_SECONDS = 120.0
WS_OPEN_TIMEOUT_SECONDS = 20.0
# §7.1: both sides ping every 20 seconds; a connection that shows no
# received traffic for 60 consecutive seconds is dead and marks the service
# offline. Liveness counts only *received* frames: aiohttp answers or
# swallows pings/pongs inside its reader and never delivers them to the
# receive loop, so the conductor's own ping bookkeeping stays invisible.
# What the loop does see is the podium's ping frames (the tunnel WebSocket
# runs with autoping=False precisely so they arrive), and the conductor
# answers each of them with a pong.
PING_INTERVAL_SECONDS = 20.0
DEAD_CONNECTION_SECONDS = 60.0
WATCHDOG_INTERVAL_SECONDS = 5.0
# §7.2: at most 128 in-flight requests per tunnel connection. A flow's
# unconsumed response data is bounded by the same section's 8 MiB; because
# the tunnel read loop must keep serving the other in-flight requests, a
# flow whose client stops consuming is abandoned at that bound instead of
# pausing the shared read (§7.2: different requests interleave).
MAX_IN_FLIGHT_REQUESTS = 128
RESPONSE_BUFFER_MAX_PENDING_BYTES = 8 * 1024 * 1024
# Each WebSocket flow has one complete-message queue. The announced message
# size limit still applies to every entry; this count limits how much work one
# slow client may retain without imposing the HTTP byte limit on WebSockets.
WS_SEND_QUEUE_MAX_MESSAGES = 64
# Wake-up cadence of an unarmed stage wait (see HttpFlow.wait_event).
_UNARMED_DEADLINE_POLL_SECONDS = 0.25
# Retired request ids remembered for in-flight frame tolerance (§7.2).
RETIRED_ID_CACHE_SIZE = 2048

# Events the tunnel read loop pushes into an HTTP flow's queue.
EVENT_START = "start"
EVENT_DATA = "data"
EVENT_END = "end"
EVENT_ERROR = "error"
EVENT_TIMEOUT = "timeout"
EVENT_OVERFLOW = "overflow"
EVENT_DEAD = "session_dead"
# Outcomes of the ws_open handshake future.
WS_READY = "ready"
WS_FAILED = "failed"


def _now() -> float:
    return time.monotonic()


class HttpFlow:
    """One in-flight proxied HTTP request and its tunnel-to-handler channel.

    The tunnel read loop never waits on this flow's client: when the client
    stops consuming and the pending data reaches the §7.2 bound, the flow is
    abandoned (the client response is cut, the podium told to stop) and the
    read loop moves on to the other in-flight requests.
    """

    def __init__(self, session: TunnelSession, flow_id: str) -> None:
        self.session = session
        self.flow_id = flow_id
        # finished: no further frames are accepted for this id (end, error,
        # cancel or session death already handled it).
        self.finished = False
        self.response_started = False
        # Stage deadline (monotonic); None until the request body finished,
        # re-armed on every response frame and every completed client write.
        self.deadline: float | None = None
        self._events: asyncio.Queue[tuple[Any, ...]] = asyncio.Queue()
        self._pending_bytes = 0

    # ---- tunnel read loop side -------------------------------------------

    async def receive_start(self, status: int, headers: dict[str, Any]) -> None:
        """Queue response_start (§7.2: exactly once, before any body frame)."""
        if self.finished or self.response_started:
            raise ProtocolError(f"unexpected response_start for request {self.flow_id}")
        self.response_started = True
        self.deadline = _now() + STAGE_TIMEOUT_SECONDS
        self._events.put_nowait((EVENT_START, status, headers))

    async def receive_data(self, data: bytes) -> None:
        """Queue one response body chunk for the client (§7.2 bound: 8 MiB).

        This runs on the tunnel read loop, so it must never wait on the
        flow's client: when the data queued but not yet written to the
        client reaches the bound (a client that stopped consuming), the flow
        is abandoned — the client response is cut, the podium is told to
        stop, and later chunks are discarded — while the read loop goes on
        serving the other requests. A client that keeps reading frees
        pending space as the consumer writes, so downloads of any total
        size stream through.
        """
        if self.finished or not self.response_started:
            raise ProtocolError(f"unexpected response_data for request {self.flow_id}")
        if self._pending_bytes + len(data) > RESPONSE_BUFFER_MAX_PENDING_BYTES:
            await self._abandon("client_disconnected")
            return
        self._pending_bytes += len(data)
        self.deadline = _now() + STAGE_TIMEOUT_SECONDS
        self._events.put_nowait((EVENT_DATA, data))

    async def _abandon(self, reason: str) -> None:
        """Cut a flow whose client stopped consuming (never blocks the tunnel).

        Marks the flow finished so later chunks are discarded, tells the
        consumer to cut the client response, and asks the podium to stop
        sending; frames still in flight are absorbed by the retired-id cache.
        """
        if self.finished:
            return
        self.finished = True
        self.session.retire_flow(self)
        self._events.put_nowait((EVENT_OVERFLOW,))
        await self.session.send_cancel_frame(self.flow_id, reason)

    def receive_end(self) -> None:
        """Queue the end of the response body."""
        if self.finished or not self.response_started:
            raise ProtocolError(f"unexpected response_end for request {self.flow_id}")
        self.finished = True
        self._events.put_nowait((EVENT_END,))

    def receive_error(self, code: str, message: str) -> None:
        """Queue a podium-reported single-request failure."""
        if self.finished:
            raise ProtocolError(f"unexpected error frame for request {self.flow_id}")
        self.finished = True
        self._events.put_nowait((EVENT_ERROR, code, message))

    # ---- producer/consumer side ------------------------------------------

    def push_timeout(self) -> None:
        """Signal a stage idle timeout (exactly once; ignored when already finished)."""
        if not self.finished:
            self._events.put_nowait((EVENT_TIMEOUT,))

    def mark_dead(self) -> None:
        """Signal that the tunnel ended (session shutdown; wins over everything)."""
        if self.finished:
            return
        self.finished = True
        self._events.put_nowait((EVENT_DEAD,))

    def progress(self, written: int = 0) -> None:
        """Account for one chunk written to the client and re-arm the stage timer.

        The written bytes free pending space: the §7.2 8 MiB bound limits the
        data queued but not yet written, never the total body size.
        """
        self._pending_bytes = max(0, self._pending_bytes - written)
        if not self.finished:
            self.deadline = _now() + STAGE_TIMEOUT_SECONDS

    async def wait_event(self) -> tuple[Any, ...] | None:
        """The next tunnel event, or None when the stage deadline expired.

        The deadline is None while the request body is still streaming (the
        producer owns that stage's timer and signals it with EVENT_TIMEOUT);
        afterwards every received frame and every completed client write
        re-arms it (§7.2: timeouts measure progress, not total duration).
        While unarmed, wait in short slices so a deadline armed by the
        producer mid-wait (right after request_end went out) takes effect
        instead of being missed by an already-blocked queue read.
        """
        while True:
            if not self._events.empty():
                return self._events.get_nowait()
            if self.deadline is None:
                try:
                    return await asyncio.wait_for(
                        self._events.get(), _UNARMED_DEADLINE_POLL_SECONDS
                    )
                except TimeoutError:
                    continue
            remaining = self.deadline - _now()
            if remaining <= 0:
                return None
            try:
                return await asyncio.wait_for(self._events.get(), remaining)
            except TimeoutError:
                continue


class WsFlow:
    """One forwarded client WebSocket with an independent ordered writer."""

    def __init__(self, session: TunnelSession, flow_id: str) -> None:
        self.session = session
        self.flow_id = flow_id
        self.finished = False
        self.ready_received = False
        self.remote_closed = False
        self.handshake_done = False
        self.client_ws: web.WebSocketResponse | None = None
        self._ready: asyncio.Future[tuple[str, Any]] = asyncio.get_running_loop().create_future()
        self._outbound: asyncio.Queue[tuple[str, str | bytes | tuple[int, str]]] = asyncio.Queue(
            maxsize=WS_SEND_QUEUE_MAX_MESSAGES
        )
        self._writer_task: asyncio.Task[None] | None = None
        self._remote_close_waiter: asyncio.Task[Any] | None = None
        self._ordered_remote_close: tuple[int, str] | None = None
        self._remote_close_wake_pending = False

    async def wait_handshake(self) -> tuple[str, Any]:
        """("ready", subprotocol) or ("failed", code, message); TimeoutError after 20 s."""
        return await asyncio.wait_for(self._ready, WS_OPEN_TIMEOUT_SECONDS)

    def resolve_ready(self, subprotocol: str | None) -> None:
        if not self._ready.done():
            self.ready_received = True
            self._ready.set_result((WS_READY, subprotocol))

    def resolve_failed(self, code: str, message: str) -> None:
        if not self._ready.done():
            self._ready.set_result((WS_FAILED, code, message))

    def enqueue(self, opcode: str, payload: str | bytes) -> bool:
        """Retain one complete message without waiting for the client writer."""
        if self.finished or self.remote_closed:
            return False
        try:
            self._outbound.put_nowait((opcode, payload))
        except asyncio.QueueFull:
            return False
        return True

    def enqueue_close(self, code: int, reason: str) -> bool:
        """Queue the remote close after all earlier application messages."""
        if self.finished or self.remote_closed:
            return False
        try:
            self._outbound.put_nowait(("close", (code, reason)))
        except asyncio.QueueFull:
            return False
        self.remote_closed = True
        return True

    def start_writer(self) -> bool:
        """Start ordered delivery after the client WebSocket handshake succeeds."""
        if self.finished or self.client_ws is None or self._writer_task is not None:
            return False
        self.handshake_done = True
        self._writer_task = asyncio.create_task(self._write_client())
        return True

    async def stop_writer(self) -> None:
        """Stop delivery and release every queued message."""
        task = self._writer_task
        self._writer_task = None
        if task is not None and task is not asyncio.current_task():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        while not self._outbound.empty():
            self._outbound.get_nowait()

    def arm_remote_close(self, handler_task: asyncio.Task[Any]) -> None:
        """Wake the client handler after earlier messages reach the client."""
        self._remote_close_waiter = handler_task
        if self._ordered_remote_close is not None and not handler_task.done():
            self._remote_close_wake_pending = handler_task.cancel()

    def consume_remote_close_wake(self, handler_task: asyncio.Task[Any]) -> tuple[int, str] | None:
        """Consume the sole cancellation sent by the ordered writer."""
        if (
            not self._remote_close_wake_pending
            or self._ordered_remote_close is None
            or handler_task.cancelling() != 1
        ):
            return None
        self._remote_close_wake_pending = False
        handler_task.uncancel()
        return self._ordered_remote_close

    def disarm_remote_close(self, handler_task: asyncio.Task[Any]) -> None:
        """Release the handler reference and any retained close payload."""
        if self._remote_close_waiter is handler_task:
            self._remote_close_waiter = None
        self._ordered_remote_close = None
        self._remote_close_wake_pending = False

    async def _write_client(self) -> None:
        """Send queued messages for this flow without blocking the tunnel reader."""
        try:
            while True:
                opcode, payload = await self._outbound.get()
                client_ws = self.client_ws
                if client_ws is None:
                    return
                if opcode == "close":
                    assert isinstance(payload, tuple)
                    self._ordered_remote_close = payload
                    waiter = self._remote_close_waiter
                    if waiter is not None and not waiter.done():
                        self._remote_close_wake_pending = waiter.cancel()
                    return
                if opcode == "text":
                    assert isinstance(payload, str)
                    await client_ws.send_str(payload)
                else:
                    assert isinstance(payload, bytes)
                    await client_ws.send_bytes(payload)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.debug(
                "client websocket writer failed for flow %s",
                self.flow_id,
                exc_info=True,
            )
            with contextlib.suppress(Exception):
                await self.session.send_cancel(self, "client_disconnected")
            self._close_client(1000, "client disconnected")
        finally:
            if self._writer_task is asyncio.current_task():
                self._writer_task = None

    async def mark_dead(self) -> None:
        """Terminate the flow on session death: fail a pending handshake, cut a live socket."""
        if self.finished:
            await self.stop_writer()
            return
        self.finished = True
        self.resolve_failed("service_offline", "the service connection was lost")
        await self.stop_writer()
        if self.client_ws is not None and not self.client_ws.closed:
            self._close_client(1001, "service disconnected")

    def _close_client(self, code: int, reason: str) -> None:
        client_ws = self.client_ws
        if client_ws is not None and not client_ws.closed:

            async def _close() -> None:
                with contextlib.suppress(Exception):
                    await client_ws.close(code=code, message=reason[:120].encode("utf-8"))

            asyncio.get_running_loop().create_task(_close())


class TunnelSession:
    """The podium-facing demultiplexer of one `/connect/v1` connection."""

    def __init__(self, ws: web.WebSocketResponse, service_id: str) -> None:
        self._ws = ws
        self.service_id = service_id
        # The podium announces its local WebSocket message limit in hello;
        # ws_data frames and client sockets are bounded by it (None: none).
        self.websocket_max_message_bytes: int | None = None
        self._http_flows: dict[str, HttpFlow] = {}
        self._ws_flows: dict[str, WsFlow] = {}
        # Ids of retired flows, oldest evicted first (§7.2: frames already in
        # flight when a flow was retired arrive afterwards and are ignored).
        self._retired: set[str] = set()
        self._retired_order: deque[str] = deque()
        self._closed = False
        self._last_activity = _now()

    # ---- flow registry ----------------------------------------------------

    @property
    def in_flight(self) -> int:
        """The number of requests this tunnel is currently forwarding (§7.2: max 128)."""
        return len(self._http_flows) + len(self._ws_flows)

    def can_accept(self) -> bool:
        return self.in_flight < MAX_IN_FLIGHT_REQUESTS

    def open_http_flow(self) -> HttpFlow:
        flow = HttpFlow(self, new_flow_id())
        self._http_flows[flow.flow_id] = flow
        return flow

    def open_ws_flow(self) -> WsFlow:
        flow = WsFlow(self, new_flow_id())
        self._ws_flows[flow.flow_id] = flow
        return flow

    def retire_flow(self, flow: HttpFlow | WsFlow) -> None:
        """Stop counting a finished flow (the busy limit tracks live ones).

        The id moves into a small retired cache: frames that were already in
        flight when the flow was retired (the client disconnected and the
        cancel is still travelling to the podium) answer as ignored instead
        of counting as a frame-contract breach that would kill the tunnel.
        """
        if isinstance(flow, HttpFlow):
            self._http_flows.pop(flow.flow_id, None)
        else:
            self._ws_flows.pop(flow.flow_id, None)
        if flow.flow_id not in self._retired:
            self._retired.add(flow.flow_id)
            self._retired_order.append(flow.flow_id)
            if len(self._retired_order) > RETIRED_ID_CACHE_SIZE:
                self._retired.discard(self._retired_order.popleft())

    def _is_retired(self, flow_id: str) -> bool:
        """Whether this id named a flow that was already retired (§7.2 race)."""
        return flow_id in self._retired

    async def send_cancel(self, flow: HttpFlow | WsFlow, reason: str) -> None:
        """Tell the podium to stop one flow; idempotent, ignores a dead tunnel.

        The reason is part of the frame contract (§7.2): only
        client_disconnected and upstream_timeout are allowed.
        """
        if flow.finished:
            return
        flow.finished = True
        self.retire_flow(flow)
        if isinstance(flow, WsFlow):
            await flow.stop_writer()
        await self.send_frame(
            {"v": PROTOCOL_VERSION, "id": flow.flow_id, "type": "cancel", "reason": reason}
        )

    async def send_cancel_frame(self, flow_id: str, reason: str) -> None:
        """Send a cancel for a flow this session no longer tracks.

        Used when a flow was already retired (abandoned) and the podium
        still needs to be told to stop; a dead tunnel suppresses the frame.
        """
        await self.send_frame(
            {"v": PROTOCOL_VERSION, "id": flow_id, "type": "cancel", "reason": reason}
        )

    # ---- sending ----------------------------------------------------------

    async def send_frame(self, header: dict[str, Any], data: bytes = b"") -> None:
        """Write one tunnel frame; ConnectionError means the tunnel is gone."""
        if self._closed:
            raise ConnectionError("the tunnel session is closed")
        await self._ws.send_bytes(encode_frame(header, data))

    # ---- lifecycle --------------------------------------------------------

    async def exchange_hello(self, service_id: str) -> int | None:
        """The §7.1 step 2 handshake: one hello frame in, one ready frame out.

        Returns the announced WebSocket message limit (None when the podium
        sets none). A ProtocolError means the connection is refused before
        any proxied request is accepted; the caller closes the socket.
        """
        while True:
            msg = await self._ws.receive()
            self._last_activity = _now()
            if msg.type == WSMsgType.BINARY:
                break
            if msg.type == WSMsgType.PING:
                with contextlib.suppress(Exception):
                    await self._ws.pong(msg.data)
                continue
            if msg.type == WSMsgType.PONG:
                continue
            if msg.type in (WSMsgType.CLOSE, WSMsgType.CLOSING, WSMsgType.ERROR):
                raise ProtocolError("the connection closed before hello")
            raise ProtocolError("tunnel frames must be binary")
        header, data = decode_frame(msg.data)
        if header.get("type") != "hello" or header.get("id") != CONNECTION_ID:
            raise ProtocolError("the first tunnel frame must be hello")
        if data:
            raise ProtocolError("hello carries no data")
        announced = validate_hello_limit(header.get("websocket_max_message_bytes"))
        await self.send_frame(
            {
                "v": PROTOCOL_VERSION,
                "id": CONNECTION_ID,
                "type": "ready",
                "service_id": service_id,
                "protocol_version": PROTOCOL_VERSION,
            }
        )
        return announced

    async def run(self) -> None:
        """Pump podium frames until the connection ends, then tear the flows down."""
        ping_task = asyncio.create_task(self._ping_loop())
        watchdog_task = asyncio.create_task(self._watchdog())
        try:
            while True:
                msg = await self._ws.receive()
                self._last_activity = _now()
                if msg.type == WSMsgType.BINARY:
                    try:
                        header, data = decode_frame(msg.data)
                        await self._dispatch(header, data)
                    except ProtocolError as exc:
                        await self._violation(exc.message)
                        break
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        # A client socket write blew up in a way the per-flow
                        # handling did not catch: the session's transport is
                        # the remaining suspect, so treat it as fatal.
                        logger.exception(
                            "tunnel %s hit an unexpected dispatch error", self.service_id
                        )
                        await self._violation("unexpected forwarding failure")
                        break
                elif msg.type == WSMsgType.PING:
                    # autoping is off so that pongs stay visible to the
                    # liveness rule; answer the podium's pings here.
                    with contextlib.suppress(Exception):
                        await self._ws.pong(msg.data)
                elif msg.type in (WSMsgType.CLOSE, WSMsgType.CLOSING, WSMsgType.ERROR):
                    break
                elif msg.type == WSMsgType.PONG:
                    pass  # only refreshes the activity stamp
                else:
                    # §7.2: tunnel frames are binary; anything else (text,
                    # ...) is a frame-contract breach and ends the session.
                    await self._violation("tunnel frames must be binary")
                    break
        finally:
            for task in (ping_task, watchdog_task):
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
            await self._shutdown()

    async def _ping_loop(self) -> None:
        """§7.1: one WebSocket ping every 20 seconds until the session ends."""
        while True:
            await asyncio.sleep(PING_INTERVAL_SECONDS)
            with contextlib.suppress(Exception):
                await self._ws.ping()

    async def _watchdog(self) -> None:
        """§7.1: a connection without valid traffic for 60 s is dead — close it."""
        while True:
            await asyncio.sleep(WATCHDOG_INTERVAL_SECONDS)
            if _now() - self._last_activity > DEAD_CONNECTION_SECONDS:
                logger.info("tunnel %s went quiet; closing it", self.service_id)
                with contextlib.suppress(Exception):
                    await self._ws.close()
                return

    async def _violation(self, reason: str) -> None:
        """Fatal frame-contract breach: log, close the socket, end every flow."""
        if self._closed:
            return
        self._closed = True
        logger.warning("tunnel %s violated the frame contract: %s", self.service_id, reason)
        with contextlib.suppress(Exception):
            await self._ws.close(code=1002, message=reason[:120].encode("utf-8"))

    async def _shutdown(self) -> None:
        """End the session: terminate every in-flight request and close the socket."""
        self._closed = True
        for flow in list(self._http_flows.values()):
            flow.mark_dead()
        self._http_flows.clear()
        for flow in list(self._ws_flows.values()):
            await flow.mark_dead()
        self._ws_flows.clear()
        with contextlib.suppress(Exception):
            if not self._ws.closed:
                await self._ws.close()

    # ---- frame dispatch ---------------------------------------------------

    async def _dispatch(self, header: dict[str, Any], data: bytes) -> None:
        """Route one podium frame; anything unexpected is a ProtocolError."""
        frame_type = header["type"]
        flow_id = header["id"]
        if frame_type == "response_start":
            flow = self._http_flows.get(flow_id)
            if flow is None:
                if self._is_retired(flow_id):
                    return  # the client left before the answer set out (§7.2)
                raise ProtocolError(f"response_start for unknown request: {flow_id}")
            status = header.get("status")
            if isinstance(status, bool) or not isinstance(status, int) or not 200 <= status <= 599:
                raise ProtocolError("response_start carries an invalid status")
            headers = header.get("headers")
            if not isinstance(headers, dict):
                raise ProtocolError("response_start headers must be an object")
            # Validate the whitelist shape here (fatal for the session on a
            # breach); the handler re-applies the same filter when writing.
            filter_response_headers(headers)
            await flow.receive_start(status, headers)
            return
        if frame_type == "response_data":
            flow = self._http_flows.get(flow_id)
            if flow is None:
                if self._is_retired(flow_id):
                    return  # already cancelled; drop the in-flight chunk
                raise ProtocolError(f"response_data for unknown request: {flow_id}")
            if len(data) > HTTP_DATA_MAX_BYTES:
                raise ProtocolError("response_data carries more than 1 MiB")
            await flow.receive_data(data)
            return
        if frame_type == "response_end":
            flow = self._http_flows.get(flow_id)
            if flow is None:
                if self._is_retired(flow_id):
                    return  # already cancelled; drop the in-flight end
                raise ProtocolError(f"response_end for unknown request: {flow_id}")
            flow.receive_end()
            self.retire_flow(flow)
            return
        if frame_type == "error":
            await self._dispatch_error(flow_id, header)
            return
        if frame_type == "ws_ready":
            flow = self._ws_flows.get(flow_id)
            if flow is None or flow.finished:
                if self._is_retired(flow_id):
                    return  # cancelled during the dial; ignore the late answer
                raise ProtocolError(f"ws_ready for unknown websocket: {flow_id}")
            status = header.get("status")
            if status != 101:
                raise ProtocolError("ws_ready must carry status 101")
            subprotocol = header.get("subprotocol")
            if subprotocol is not None and not isinstance(subprotocol, str):
                raise ProtocolError("ws_ready subprotocol must be a string or null")
            flow.resolve_ready(subprotocol)
            return
        if frame_type == "ws_data":
            await self._dispatch_ws_data(flow_id, header, data)
            return
        if frame_type == "ws_close":
            flow = self._ws_flows.get(flow_id)
            if flow is None or flow.finished or not flow.ready_received:
                # Both ends close the same flow around the same time, so a
                # late ws_close for a retired id is normal and ignored;
                # anything else would tear down the whole tunnel.
                logger.debug("ignoring ws_close for retired websocket: %s", flow_id)
                return
            if flow.remote_closed:
                logger.debug("ignoring repeated ws_close for websocket: %s", flow_id)
                return
            code = header.get("code", 1000)
            if isinstance(code, bool) or not isinstance(code, int) or not 1000 <= code <= 4999:
                code = 1000
            reason = header.get("reason")
            if not flow.enqueue_close(code, reason if isinstance(reason, str) else ""):
                flow.finished = True
                self.retire_flow(flow)
                await flow.stop_writer()
                flow._close_client(1013, "client is not consuming messages")
                return
            return
        # hello/ready live in the connect handshake; request frames and cancel
        # travel conductor -> podium only (§7.2).
        raise ProtocolError(f"unexpected frame type from the podium side: {frame_type}")

    async def _dispatch_error(self, flow_id: str, header: dict[str, Any]) -> None:
        """An error frame ends exactly one request (§7.2 status mapping)."""
        http_flow = self._http_flows.get(flow_id)
        if http_flow is not None:
            http_flow.receive_error(
                str(header.get("code", "upstream_error")), header.get("message", "")
            )
            self.retire_flow(http_flow)
            return
        ws_flow = self._ws_flows.get(flow_id)
        if ws_flow is not None:
            if ws_flow.remote_closed:
                return
            if ws_flow.finished:
                raise ProtocolError(f"error frame for finished websocket: {flow_id}")
            ws_flow.finished = True
            self.retire_flow(ws_flow)
            await ws_flow.stop_writer()
            if not ws_flow.handshake_done:
                ws_flow.resolve_failed(
                    str(header.get("code", "upstream_error")), header.get("message", "")
                )
            else:
                # A post-handshake error is not part of the contract; cut the
                # client socket so it does not hang.
                ws_flow._close_client(1011, "the service reported an error")
            return
        if self._is_retired(flow_id):
            return  # the flow was cancelled while the error was in flight
        raise ProtocolError(f"error frame for unknown request: {flow_id}")

    async def _dispatch_ws_data(self, flow_id: str, header: dict[str, Any], data: bytes) -> None:
        """Validate and queue one whole podium message without waiting on its client."""
        flow = self._ws_flows.get(flow_id)
        if flow is None or flow.finished:
            if self._is_retired(flow_id):
                return  # cancelled; drop the in-flight message
            raise ProtocolError(f"ws_data for unknown websocket: {flow_id}")
        if flow.remote_closed:
            return
        if not flow.ready_received:
            raise ProtocolError(f"ws_data before ws_ready: {flow_id}")
        if header.get("direction") != "to_client":
            raise ProtocolError("the conductor only sends to_podium ws_data")
        opcode = header.get("opcode")
        if opcode not in ("text", "binary"):
            raise ProtocolError("ws_data opcode must be text or binary")
        announced = self.websocket_max_message_bytes
        if announced is not None and len(data) > announced:
            raise ProtocolError("ws_data message exceeds the announced maximum")
        payload: str | bytes = data.decode("utf-8") if opcode == "text" else data
        if flow.enqueue(opcode, payload):
            return
        # This client is not consuming fast enough. End only its flow; the
        # retired id absorbs frames already sent by Podium while other flows
        # continue through the shared reader.
        await self.send_cancel(flow, "client_disconnected")
        flow._close_client(1013, "client is not consuming messages")


def new_flow_id() -> str:
    """A fresh request id (unique per connection, §7.2)."""
    return str(uuid.uuid4())
