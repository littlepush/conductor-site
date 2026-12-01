"""Test doubles for the proxy tests: a fake podium local server, a
frame-level fake tunnel client, and a bridge that forwards tunnel frames to
the fake podium like the real connector would.

`FakeLocalPodium` is the loopback aiohttp app the tunnel forwards to; it
records every request (method, path, query and headers), serves configured
or slow responses, and echoes WebSockets on /ws/client and /ws/terminal.

`FakeTunnelClient` dials `/connect/v1` like the podium connector does
(hello/ready handshake) but stays at the frame level, so tests can craft
exact sequences: interleaved requests, oversized frames, bad frame types,
stalls and cancellations.

`LocalBridge` pumps one `FakeTunnelClient` against one `FakeLocalPodium`
HTTP requests and WebSocket opens included — the full proxied path without
importing the podium package (the real connector gets its own integration
tests).

Usage examples:
    env = await ProxyEnv.create(client, max_message_bytes=2**21)
    status, headers, body = await env.http("GET", "/api/ping")
    await env.aclose()
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import struct
from typing import Any

import aiohttp
from aiohttp import WSMsgType, web
from aiohttp.test_utils import TestClient

from conductor_service.proxy.protocol import (
    PROTOCOL_VERSION,
    decode_frame,
    encode_frame,
)
from conductor_service.proxy.tunnel import KEY_TUNNELS
from helpers import authorize_and_register_reverse, register_user

# Frame size one request_data / response_data frame carries at most (§7.2).
BRIDGE_CHUNK_BYTES = 1024 * 1024
RESPONSE_CHUNK_BYTES = 256 * 1024


class FakeLocalPodium:
    """A stand-in for the local podium: recording routes plus an echo WebSocket."""

    def __init__(self, *, subprotocols: tuple[str, ...] = ()) -> None:
        self.requests: list[dict[str, Any]] = []
        # path -> (status, headers dict, body bytes); unknown paths answer 200 JSON.
        self.responses: dict[str, tuple[int, dict[str, str], bytes]] = {}
        # path -> seconds to sleep before answering (stall tests).
        self.slow: dict[str, float] = {}
        # path -> custom handler(request) -> web.Response (streaming uploads).
        self.handlers: dict[str, Any] = {}
        self.ws_close_codes: list[int | None] = []
        self.subprotocols = subprotocols
        self.port: int | None = None
        self._runner: web.AppRunner | None = None

    async def start(self) -> None:
        app = web.Application()
        app.router.add_route("*", "/api/{tail:.*}", self._handle)
        app.router.add_route("*", "/web/{tail:.*}", self._handle)
        app.router.add_get("/ws/client", self._handle_ws)
        app.router.add_get("/ws/terminal", self._handle_ws)
        self._runner = web.AppRunner(app, access_log=None)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await site.start()
        assert site._server is not None and site._server.sockets
        self.port = site._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None

    def base_url(self) -> str:
        assert self.port is not None
        return f"http://127.0.0.1:{self.port}"

    def set_response(self, path: str, status: int, headers: dict[str, str], body: bytes) -> None:
        self.responses[path] = (status, headers, body)

    def register_handler(self, path: str, handler: Any) -> None:
        self.handlers[path] = handler

    async def _handle(self, request: web.Request) -> web.StreamResponse:
        self.requests.append(
            {
                "method": request.method,
                "path": request.path,
                "query": request.query_string,
                "headers": {k: request.headers.getall(k) for k in request.headers},
            }
        )
        handler = self.handlers.get(request.path)
        if handler is not None:
            return await handler(request)
        delay = self.slow.get(request.path)
        if delay is not None:
            await asyncio.sleep(delay)
        preset = self.responses.get(request.path)
        if preset is not None:
            status, headers, body = preset
            return web.Response(status=status, headers=headers, body=body)
        return web.json_response({"path": request.path, "method": request.method})

    async def _handle_ws(self, request: web.Request) -> web.StreamResponse:
        ws = web.WebSocketResponse(autoping=True, protocols=self.subprotocols)
        await ws.prepare(request)
        async for msg in ws:
            if msg.type == WSMsgType.TEXT:
                text = msg.data
                if text.startswith("close:"):
                    code = int(text.split(":", 1)[1])
                    await ws.close(code=code, message=b"as requested")
                    break
                await ws.send_str(f"echo:{text}")
            elif msg.type == WSMsgType.BINARY:
                await ws.send_bytes(b"bin:" + msg.data)
            elif msg.type in (WSMsgType.CLOSE, WSMsgType.CLOSING, WSMsgType.ERROR):
                break
        self.ws_close_codes.append(ws.close_code)
        return ws


class FakeTunnelClient:
    """A frame-level stand-in for the podium connector's tunnel session.

    Like the real connector it keeps the §7.1 liveness contract: it sends a
    WebSocket ping every `ping_interval` seconds (None disables the loop for
    the silence tests).
    """

    def __init__(
        self,
        client: TestClient,
        reverse_token: str,
        *,
        max_message_bytes: int | None = None,
        ping_interval: float | None = 20.0,
    ) -> None:
        self._client = client
        self._reverse_token = reverse_token
        self.max_message_bytes = max_message_bytes
        self.ping_interval = ping_interval
        self.service_id: str | None = None
        self.ws: Any | None = None
        self._ping_task: asyncio.Task[None] | None = None

    async def connect(self, *, hello_max: int | None | object = "same") -> str:
        """Dial the tunnel, send hello and wait for ready; returns the service id."""
        hello_value = self.max_message_bytes if hello_max == "same" else hello_max
        headers = {"Authorization": f"Bearer {self._reverse_token}"}
        self.ws = await self._client.ws_connect("/connect/v1", headers=headers, autoping=True)
        await self.send_frame(
            {
                "v": PROTOCOL_VERSION,
                "id": "connection",
                "type": "hello",
                "websocket_max_message_bytes": hello_value,
            }
        )
        header, _data = await self.receive_frame()
        assert header["type"] == "ready", f"expected ready, got {header}"
        self.service_id = header["service_id"]
        assert header["protocol_version"] == PROTOCOL_VERSION
        if self.ping_interval is not None:
            self._ping_task = asyncio.get_running_loop().create_task(self._ping_loop())
        return self.service_id

    async def _ping_loop(self) -> None:
        """§7.1: one WebSocket ping per interval until the socket ends."""
        while self.ws is not None and not self.ws.closed:
            await asyncio.sleep(self.ping_interval or 0.0)
            try:
                await self.ws.ping()
            except Exception:
                return

    async def send_frame(self, header: dict[str, Any], data: bytes = b"") -> None:
        assert self.ws is not None
        await self.ws.send_bytes(encode_frame(header, data))

    async def send_raw(self, payload: bytes) -> None:
        assert self.ws is not None
        await self.ws.send_bytes(payload)

    async def receive_frame(self, timeout: float = 10.0) -> tuple[dict[str, Any], bytes]:
        assert self.ws is not None
        msg = await asyncio.wait_for(self.ws.receive(), timeout)
        assert msg.type == WSMsgType.BINARY, f"expected a frame, got {msg.type}: {msg}"
        return decode_frame(msg.data)

    async def receive_until(
        self, frame_type: str, timeout: float = 10.0
    ) -> tuple[dict[str, Any], bytes]:
        """Read frames until one of the wanted type arrives (later ones are lost)."""
        while True:
            header, data = await self.receive_frame(timeout)
            if header["type"] == frame_type:
                return header, data

    async def http(
        self,
        method: str,
        path: str,
        *,
        query: str = "",
        headers: dict[str, Any] | None = None,
        body: bytes = b"",
        chunk_size: int = BRIDGE_CHUNK_BYTES,
        request_id: str | None = None,
    ) -> tuple[int, dict[str, Any], bytes]:
        """One complete HTTP exchange: start/data/end frames out, response frames in."""
        rid = request_id or f"req-{path}-{method}"
        start: dict[str, Any] = {
            "v": PROTOCOL_VERSION,
            "id": rid,
            "type": "request_start",
            "method": method,
            "path": path,
            "query": query,
            "headers": headers or {},
        }
        await self.send_frame(start)
        for offset in range(0, len(body), chunk_size):
            await self.send_frame(
                {"v": PROTOCOL_VERSION, "id": rid, "type": "request_data"},
                body[offset : offset + chunk_size],
            )
        await self.send_frame({"v": PROTOCOL_VERSION, "id": rid, "type": "request_end"})
        return await self.collect_response(rid)

    async def collect_response(self, rid: str) -> tuple[int, dict[str, Any], bytes]:
        """Read frames of one request id until response_end and rebuild the response."""
        status: int | None = None
        response_headers: dict[str, Any] = {}
        body = bytearray()
        while True:
            header, data = await self.receive_frame()
            assert header["id"] == rid, f"frame for wrong request: {header}"
            kind = header["type"]
            if kind == "response_start":
                status = header["status"]
                response_headers = header.get("headers", {})
            elif kind == "response_data":
                body.extend(data)
            elif kind == "response_end":
                assert status is not None, "response_end before response_start"
                return status, response_headers, bytes(body)
            elif kind == "error":
                # The conductor reports the failure as a plain error frame.
                return (
                    header.get("code", "error"),
                    {"x-error-frame": header.get("message", "")},
                    b"",
                )
            else:
                raise AssertionError(f"unexpected frame during response: {header}")

    async def close(self) -> None:
        if self._ping_task is not None:
            self._ping_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._ping_task
            self._ping_task = None
        if self.ws is not None and not self.ws.closed:
            await self.ws.close()
        self.ws = None


class LocalBridge:
    """Pump a FakeTunnelClient against a FakeLocalPodium (the connector's job).

    HTTP request frames become loopback requests, response frames go back
    with the whitelisted headers; ws_open dials the local echo socket.
    Runs as a background task; started with `serve()` and stopped on close.
    """

    def __init__(self, tunnel: FakeTunnelClient, podium: FakeLocalPodium) -> None:
        self.tunnel = tunnel
        self.podium = podium
        self._http = aiohttp.ClientSession(auto_decompress=False)
        self._task: asyncio.Task[None] | None = None
        self.cancels: list[str] = []
        self._body_queues: dict[str, asyncio.Queue[bytes | None]] = {}
        self._ws_flows: dict[
            str, tuple[asyncio.Queue[tuple[dict[str, Any], bytes] | None], asyncio.Event]
        ] = {}
        self._flows: set[asyncio.Task[None]] = set()

    def serve(self) -> None:
        self._task = asyncio.get_running_loop().create_task(self._run())

    async def _run(self) -> None:
        try:
            while self.tunnel.ws is not None and not self.tunnel.ws.closed:
                header, data = await self.tunnel.receive_frame(timeout=60.0)
                kind = header["type"]
                if kind in ("request_data", "request_end"):
                    # Body frames feed the streaming request started earlier.
                    queue = self._body_queues.get(header["id"])
                    if queue is not None:
                        queue.put_nowait(data if kind == "request_data" else None)
                    continue
                if kind in ("ws_data", "ws_close"):
                    self._route_ws_frame(header, data)
                    continue
                # Each flow runs in its own task (like the real connector):
                # the read loop must stay free for body frames while the
                # local request is in flight, or a streaming upload would
                # deadlock against its own response. The body queue is
                # registered HERE, before the task runs, because the loop
                # can see request_data before the spawned task gets
                # scheduled (the real connector registers its flow in the
                # dispatch step the same way).
                if kind == "request_start":
                    self._body_queues[header["id"]] = asyncio.Queue()
                    self._spawn(self._forward_http(header, data))
                elif kind == "ws_open":
                    self._spawn(self._forward_ws(header, data))
                elif kind == "cancel":
                    await self._record_cancel(header, data)
        except (TimeoutError, asyncio.CancelledError):
            return
        except AssertionError:
            return  # the socket closed mid-read; the test is ending

    def _spawn(self, coro) -> None:  # type: ignore[no-untyped-def]
        task = asyncio.get_running_loop().create_task(coro)
        self._flows.add(task)
        task.add_done_callback(self._flows.discard)

    async def _forward_http(self, start: dict[str, Any], _data: bytes) -> None:
        rid = start["id"]
        url = f"{self.podium.base_url()}{start['path']}"
        if start.get("query"):
            url = f"{url}?{start['query']}"
        body_queue = self._body_queues.get(rid)
        if body_queue is None:  # defensive: the read loop pre-registers it
            body_queue = asyncio.Queue()
            self._body_queues[rid] = body_queue

        async def body_stream():  # type: ignore[no-untyped-def]
            while True:
                chunk = await body_queue.get()
                if chunk is None:
                    return
                yield chunk

        try:
            headers: list[tuple[str, str]] = []
            for name, value in (start.get("headers") or {}).items():
                values = value if isinstance(value, list) else [value]
                headers.extend((name, item) for item in values)
            async with self._http.request(
                start["method"], url, headers=headers, data=body_stream(), allow_redirects=False
            ) as response:
                filtered: dict[str, Any] = {}
                for name, value in response.headers.items():
                    if name in filtered:
                        previous = filtered[name]
                        filtered[name] = (
                            previous if isinstance(previous, list) else [previous]
                        ) + [value]
                    else:
                        filtered[name] = value
                await self.tunnel.send_frame(
                    {
                        "v": PROTOCOL_VERSION,
                        "id": rid,
                        "type": "response_start",
                        "status": response.status,
                        "headers": filtered,
                    }
                )
                while True:
                    chunk = await response.content.read(RESPONSE_CHUNK_BYTES)
                    if not chunk:
                        break
                    await self.tunnel.send_frame(
                        {"v": PROTOCOL_VERSION, "id": rid, "type": "response_data"}, chunk
                    )
                await self.tunnel.send_frame(
                    {"v": PROTOCOL_VERSION, "id": rid, "type": "response_end"}
                )
        except Exception:
            await self.tunnel.send_frame(
                {
                    "v": PROTOCOL_VERSION,
                    "id": rid,
                    "type": "error",
                    "code": "upstream_error",
                    "message": "the local request failed",
                }
            )
        finally:
            self._body_queues.pop(rid, None)

    async def _forward_ws(self, start: dict[str, Any], _data: bytes) -> None:
        """Dial the local echo socket, report ws_ready, and pump both directions.

        The tunnel read loop (the single receiver) routes ws_data / ws_close
        frames into the per-flow inbound queue via _route_ws_frame; this task
        drains it into the local socket and pumps local messages back.
        """
        rid = start["id"]
        url = f"{self.podium.base_url()}{start['path']}"
        if start.get("query"):
            url = f"{url}?{start['query']}"
        offered = start.get("headers", {}).get("Sec-WebSocket-Protocol")
        protocols = (
            tuple(
                token.strip()
                for value in (offered if isinstance(offered, list) else [offered])
                for token in str(value).split(",")
                if token.strip()
            )
            if offered
            else ()
        )
        try:
            local_ws = await self._http.ws_connect(url, protocols=protocols, max_msg_size=0)
        except Exception:
            await self.tunnel.send_frame(
                {
                    "v": PROTOCOL_VERSION,
                    "id": rid,
                    "type": "error",
                    "code": "upstream_error",
                    "message": "the local websocket dial failed",
                }
            )
            return
        await self.tunnel.send_frame(
            {
                "v": PROTOCOL_VERSION,
                "id": rid,
                "type": "ws_ready",
                "status": 101,
                "subprotocol": local_ws.protocol or None,
            }
        )
        inbound: asyncio.Queue[tuple[str, dict[str, Any], bytes] | None] = asyncio.Queue()
        stopping = asyncio.Event()
        self._ws_flows[rid] = (inbound, stopping)

        async def to_podium() -> None:
            while not stopping.is_set():
                entry = await inbound.get()
                if entry is None or stopping.is_set():
                    return
                kind, header, data = entry
                if kind == "close":
                    # A conductor ws_close (or cancel): mirror the code the
                    # client used onto the local socket.
                    code = header.get("code", 1000)
                    await local_ws.close(code=code if isinstance(code, int) else 1000, message=b"")
                    return
                if header.get("opcode") == "text":
                    await local_ws.send_str(data.decode("utf-8"))
                else:
                    await local_ws.send_bytes(data)

        async def to_client() -> None:
            # aiohttp's client async-for raises StopAsyncIteration on the
            # CLOSE message without exposing it, so the code the local
            # podium used is read from local_ws.close_code afterwards.
            async for msg in local_ws:
                if stopping.is_set():
                    return
                if msg.type == WSMsgType.TEXT:
                    await self.tunnel.send_frame(
                        {
                            "v": PROTOCOL_VERSION,
                            "id": rid,
                            "type": "ws_data",
                            "opcode": "text",
                            "direction": "to_client",
                        },
                        msg.data.encode("utf-8"),
                    )
                elif msg.type == WSMsgType.BINARY:
                    await self.tunnel.send_frame(
                        {
                            "v": PROTOCOL_VERSION,
                            "id": rid,
                            "type": "ws_data",
                            "opcode": "binary",
                            "direction": "to_client",
                        },
                        msg.data,
                    )
            if not stopping.is_set():
                await self.tunnel.send_frame(
                    {
                        "v": PROTOCOL_VERSION,
                        "id": rid,
                        "type": "ws_close",
                        "code": local_ws.close_code or 1000,
                        "reason": "",
                    }
                )

        try:
            await asyncio.gather(to_podium(), to_client(), return_exceptions=True)
        finally:
            stopping.set()
            self._ws_flows.pop(rid, None)
            inbound.put_nowait(None)
            if not local_ws.closed:
                await local_ws.close()

    def _route_ws_frame(self, header: dict[str, Any], data: bytes) -> None:
        """Deliver a ws_data / ws_close frame of a live ws flow (single-reader routing)."""
        flow = self._ws_flows.get(header["id"])
        if flow is None:
            return
        inbound, stopping = flow
        if stopping.is_set():
            return
        if header["type"] == "ws_data":
            inbound.put_nowait(("data", header, data))
        else:
            inbound.put_nowait(("close", header, data))

    async def _record_cancel(self, header: dict[str, Any], _data: bytes) -> None:
        self.cancels.append(header.get("reason", ""))
        # Cancelling also aborts a pending ws flow's inbound stream.
        self._route_ws_frame({"id": header["id"], "type": "ws_close", "code": 1000}, b"")

    async def close(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError, AssertionError):
                await self._task
            self._task = None
        for task in list(self._flows):
            task.cancel()
        if self._flows:
            await asyncio.gather(*list(self._flows), return_exceptions=True)
        await self._http.close()


class ProxyEnv:
    """A ready-to-proxy setup: account, device authorization, fake podium, live tunnel."""

    def __init__(
        self,
        client: TestClient,
        cookie: str,
        tunnel: FakeTunnelClient,
        podium: FakeLocalPodium,
        bridge: LocalBridge | None,
        service_id: str,
        reverse_token: str,
        pat: str,
    ) -> None:
        self.client = client
        self.cookie = cookie
        self.tunnel = tunnel
        self.podium = podium
        self.bridge = bridge
        self.service_id = service_id
        self.reverse_token = reverse_token
        self.pat = pat

    @classmethod
    async def create(
        cls,
        client: TestClient,
        *,
        max_message_bytes: int | None = None,
        podium_subprotocols: tuple[str, ...] = (),
        with_bridge: bool = True,
        ping_interval: float | None = 20.0,
    ) -> ProxyEnv:
        """Register an account, authorize a device and open the tunnel."""
        _status, _body, cookie = await register_user(client)
        assert cookie is not None
        payload = await authorize_and_register_reverse(client, cookie)
        podium = FakeLocalPodium(subprotocols=podium_subprotocols)
        await podium.start()
        tunnel = FakeTunnelClient(
            client,
            payload["reverse_token"],
            max_message_bytes=max_message_bytes,
            ping_interval=ping_interval,
        )
        service_id = await tunnel.connect()
        for _ in range(100):
            if service_id in client.server.app[KEY_TUNNELS]:
                break
            await asyncio.sleep(0.01)
        else:
            raise AssertionError("the tunnel was not registered after its ready response")
        bridge = None
        if with_bridge:
            bridge = LocalBridge(tunnel, podium)
            bridge.serve()
        return cls(
            client,
            cookie,
            tunnel,
            podium,
            bridge,
            service_id,
            payload["reverse_token"],
            payload["pat"],
        )

    def url(self, tail: str) -> str:
        """A proxied path for this service (browser form)."""
        return f"/p/{self.service_id}{tail}"

    def cookie_headers(self) -> dict[str, str]:
        return {"Cookie": f"conductor_session={self.cookie}"}

    async def http(
        self, method: str, tail: str, **kwargs: Any
    ) -> tuple[int, dict[str, Any], bytes]:
        """A complete proxied exchange through the conductor (frame level)."""
        return await self.tunnel.http(method, tail, **kwargs)

    async def aclose(self) -> None:
        if self.bridge is not None:
            await self.bridge.close()
        await self.tunnel.close()
        await self.podium.stop()


def make_frame(header: dict[str, Any], data: bytes = b"") -> bytes:
    """A raw tunnel message (for protocol-violation tests)."""
    header_bytes = json.dumps(header).encode("utf-8")
    return struct.pack(">I", len(header_bytes)) + header_bytes + data
