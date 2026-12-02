"""Proxied WebSocket tests (design doc §4, §7.2, §10 D): the two allowed
paths, Origin checks, subprotocol negotiation, messages over 1 MiB within
the announced limit, the 1009 close for oversized messages, close-code
propagation and disconnect handling.
"""

from __future__ import annotations

import asyncio
import contextlib
from typing import Any

import pytest
from aiohttp import WSMsgType, WSServerHandshakeError, web
from aiohttp.test_utils import TestClient

from conductor_service.proxy.tunnel import KEY_TUNNELS
from helpers import (
    PUBLIC_URL,
    bearer_headers,
    cookie_headers,
    create_client_token,
    register_user,
)
from proxy_fakes import ProxyEnv

pytestmark = pytest.mark.asyncio

# One message under the 1 MiB HTTP data limit and one over it, both within
# the 2 MiB maximum announced in hello (§7.2: ws_data is not bounded by the
# HTTP data limits).
LARGE_MESSAGE = bytes((i % 251) for i in range(1536 * 1024))  # 1.5 MiB


@pytest.fixture
def ws_open_timeouts(monkeypatch: pytest.MonkeyPatch) -> float:
    """Shrink the ws_open handshake window to a testable value."""
    value = 0.5
    monkeypatch.setattr("conductor_service.proxy.tunnel.WS_OPEN_TIMEOUT_SECONDS", value)
    return value


def _origin_headers(cookie: str) -> dict[str, str]:
    return {"Cookie": f"conductor_session={cookie}", "Origin": PUBLIC_URL}


async def test_ws_requires_authentication(client: TestClient) -> None:
    env = await ProxyEnv.create(client)
    try:
        with pytest.raises(WSServerHandshakeError) as info:
            await client.ws_connect(env.url("/ws/client"))
        assert info.value.status == 401
    finally:
        await env.aclose()


async def test_ws_unknown_service_answers_404(client: TestClient) -> None:
    env = await ProxyEnv.create(client)
    try:
        with pytest.raises(WSServerHandshakeError) as info:
            await client.ws_connect(
                "/p/00000000-0000-0000-0000-000000000000/ws/client",
                headers=cookie_headers(env.cookie),
            )
        assert info.value.status == 404
    finally:
        await env.aclose()


async def test_ws_other_account_is_404(client: TestClient) -> None:
    env = await ProxyEnv.create(client)
    try:
        _status, _body, other_cookie = await register_user(client, email="other@example.com")
        with pytest.raises(WSServerHandshakeError) as info:
            await client.ws_connect(
                env.url("/ws/client"), headers=cookie_headers(other_cookie or "")
            )
        assert info.value.status == 404
    finally:
        await env.aclose()


async def test_ws_browser_handshake_requires_site_origin(client: TestClient) -> None:
    """Cookie-carried WebSocket handshakes must come from the site (§4)."""
    env = await ProxyEnv.create(client)
    try:
        with pytest.raises(WSServerHandshakeError) as info:
            await client.ws_connect(
                env.url("/ws/client"),
                headers={
                    "Cookie": f"conductor_session={env.cookie}",
                    "Origin": "https://evil.example",
                },
            )
        assert info.value.status == 403
        # The right origin connects.
        ws = await client.ws_connect(env.url("/ws/client"), headers=_origin_headers(env.cookie))
        await ws.send_str("hi")
        assert (await ws.receive()).data == "echo:hi"
        await ws.close()
        # A bearer-token client sends no cookie and needs no Origin.
        response = await client.post(
            "/api/conductor/app-tokens",
            json={"email": "user@example.com", "password": "correct-horse-battery"},
        )
        pat = (await response.json())["token"]
        issue_status, issue_body = await create_client_token(client, pat, env.service_id)
        assert issue_status == 201
        ws2 = await client.ws_connect(
            env.url("/ws/terminal"), headers=bearer_headers(issue_body["client_token"])
        )
        await ws2.send_str("ho")
        assert (await ws2.receive()).data == "echo:ho"
        await ws2.close()
    finally:
        await env.aclose()


async def test_ws_messages_round_trip_both_directions(client: TestClient) -> None:
    """Text, binary and >1 MiB messages survive in both directions (§10 D)."""
    env = await ProxyEnv.create(client, max_message_bytes=2 * 1024 * 1024)
    try:
        ws = await client.ws_connect(env.url("/ws/client"), headers=_origin_headers(env.cookie))
        await ws.send_str("hello")
        reply = await ws.receive()
        assert reply.type == WSMsgType.TEXT and reply.data == "echo:hello"

        await ws.send_bytes(b"small")
        reply = await ws.receive()
        assert reply.type == WSMsgType.BINARY and reply.data == b"bin:small"

        # 1.5 MiB: over the HTTP data limit, within the announced maximum.
        await ws.send_bytes(LARGE_MESSAGE)
        reply = await ws.receive()
        assert reply.type == WSMsgType.BINARY
        assert reply.data == b"bin:" + LARGE_MESSAGE
        await ws.close()
    finally:
        await env.aclose()


async def test_messages_before_client_handshake_are_delivered_once_in_order(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Messages following ws_ready wait for client preparation without ending the tunnel."""
    env = await ProxyEnv.create(client, with_bridge=False)
    prepare_started = asyncio.Event()
    allow_prepare = asyncio.Event()
    original_prepare = web.WebSocketResponse.prepare
    connection: asyncio.Task[Any] | None = None
    ws = None

    async def paused_prepare(self, request):
        if request.path == env.url("/ws/client"):
            prepare_started.set()
            await allow_prepare.wait()
        return await original_prepare(self, request)

    monkeypatch.setattr(web.WebSocketResponse, "prepare", paused_prepare)
    try:
        connection = asyncio.create_task(
            client.ws_connect(env.url("/ws/client"), headers=_origin_headers(env.cookie))
        )
        opened, _data = await env.tunnel.receive_until("ws_open")
        flow_id = opened["id"]
        await env.tunnel.send_frame(
            {
                "v": 1,
                "id": flow_id,
                "type": "ws_ready",
                "status": 101,
                "subprotocol": None,
            }
        )
        await env.tunnel.send_frame(
            {
                "v": 1,
                "id": flow_id,
                "type": "ws_data",
                "opcode": "text",
                "direction": "to_client",
            },
            b"hello",
        )
        await env.tunnel.send_frame(
            {
                "v": 1,
                "id": flow_id,
                "type": "ws_data",
                "opcode": "binary",
                "direction": "to_client",
            },
            b"second",
        )
        await env.tunnel.send_frame(
            {
                "v": 1,
                "id": flow_id,
                "type": "ws_close",
                "code": 4321,
                "reason": "complete",
            }
        )
        await asyncio.wait_for(prepare_started.wait(), 5)

        pending_http = asyncio.create_task(
            client.get(env.url("/api/parallel"), headers=env.cookie_headers())
        )
        request_start, _data = await env.tunnel.receive_until("request_start")
        await env.tunnel.receive_until("request_end")
        request_id = request_start["id"]
        await env.tunnel.send_frame(
            {
                "v": 1,
                "id": request_id,
                "type": "response_start",
                "status": 200,
                "headers": {"Content-Type": "text/plain", "Content-Length": "2"},
            }
        )
        await env.tunnel.send_frame({"v": 1, "id": request_id, "type": "response_data"}, b"ok")
        await env.tunnel.send_frame({"v": 1, "id": request_id, "type": "response_end"})
        response = await asyncio.wait_for(pending_http, 5)
        assert response.status == 200
        assert await response.text() == "ok"

        allow_prepare.set()
        ws = await asyncio.wait_for(connection, 5)
        first = await asyncio.wait_for(ws.receive(), 5)
        second = await asyncio.wait_for(ws.receive(), 5)
        closed = await asyncio.wait_for(ws.receive(), 5)
        assert first.type == WSMsgType.TEXT and first.data == "hello"
        assert second.type == WSMsgType.BINARY and second.data == b"second"
        assert closed.type == WSMsgType.CLOSE and ws.close_code == 4321
    finally:
        allow_prepare.set()
        if connection is not None and not connection.done():
            connection.cancel()
            await asyncio.gather(connection, return_exceptions=True)
        if ws is not None:
            await ws.close()
        await env.aclose()


async def test_slow_websocket_writer_does_not_block_other_flows(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A waiting client write does not pause another WebSocket, HTTP, or tunnel ping."""
    env = await ProxyEnv.create(client, with_bridge=False, ping_interval=None)
    write_started = asyncio.Event()
    allow_write = asyncio.Event()
    original_send_str = web.WebSocketResponse.send_str
    slow_ws = None
    fast_ws = None

    async def open_websocket() -> tuple[Any, str]:
        connection = asyncio.create_task(
            client.ws_connect(env.url("/ws/client"), headers=_origin_headers(env.cookie))
        )
        opened, _data = await env.tunnel.receive_until("ws_open")
        await env.tunnel.send_frame(
            {
                "v": 1,
                "id": opened["id"],
                "type": "ws_ready",
                "status": 101,
                "subprotocol": None,
            }
        )
        return await asyncio.wait_for(connection, 5), opened["id"]

    async def paused_send_str(self, data, compress=None):
        if data == "blocked":
            write_started.set()
            await allow_write.wait()
        return await original_send_str(self, data, compress=compress)

    try:
        slow_ws, slow_id = await open_websocket()
        fast_ws, fast_id = await open_websocket()
        monkeypatch.setattr(web.WebSocketResponse, "send_str", paused_send_str)

        await env.tunnel.send_frame(
            {
                "v": 1,
                "id": slow_id,
                "type": "ws_data",
                "opcode": "text",
                "direction": "to_client",
            },
            b"blocked",
        )
        await asyncio.wait_for(write_started.wait(), 5)
        await env.tunnel.send_frame(
            {
                "v": 1,
                "id": fast_id,
                "type": "ws_data",
                "opcode": "text",
                "direction": "to_client",
            },
            b"fast",
        )

        pending_http = asyncio.create_task(
            client.get(env.url("/api/parallel"), headers=env.cookie_headers())
        )
        request_start, _data = await env.tunnel.receive_until("request_start")
        await env.tunnel.receive_until("request_end")
        request_id = request_start["id"]
        await env.tunnel.send_frame(
            {
                "v": 1,
                "id": request_id,
                "type": "response_start",
                "status": 204,
                "headers": {},
            }
        )
        await env.tunnel.send_frame({"v": 1, "id": request_id, "type": "response_end"})

        session = client.app[KEY_TUNNELS][env.service_id]
        previous_activity = session._last_activity
        await env.tunnel.ws.ping()
        for _ in range(100):
            if session._last_activity > previous_activity:
                break
            await asyncio.sleep(0.01)

        fast = await asyncio.wait_for(fast_ws.receive(), 5)
        response = await asyncio.wait_for(pending_http, 5)
        assert fast.type == WSMsgType.TEXT and fast.data == "fast"
        assert response.status == 204
        assert session._last_activity > previous_activity

        allow_write.set()
        slow = await asyncio.wait_for(slow_ws.receive(), 5)
        assert slow.type == WSMsgType.TEXT and slow.data == "blocked"
    finally:
        allow_write.set()
        if slow_ws is not None:
            await slow_ws.close()
        if fast_ws is not None:
            await fast_ws.close()
        await env.aclose()


async def test_tunnel_shutdown_cleans_writer_after_remote_close(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tunnel shutdown stops a blocked writer after the remote close is queued."""
    env = await ProxyEnv.create(client, with_bridge=False, ping_interval=None)
    write_started = asyncio.Event()
    allow_write = asyncio.Event()
    original_send_str = web.WebSocketResponse.send_str
    ws = None

    async def paused_send_str(self, data, compress=None):
        if data == "blocked-before-close":
            write_started.set()
            await allow_write.wait()
        return await original_send_str(self, data, compress=compress)

    monkeypatch.setattr(web.WebSocketResponse, "send_str", paused_send_str)
    try:
        connection = asyncio.create_task(
            client.ws_connect(env.url("/ws/client"), headers=_origin_headers(env.cookie))
        )
        opened, _data = await env.tunnel.receive_until("ws_open")
        flow_id = opened["id"]
        await env.tunnel.send_frame(
            {
                "v": 1,
                "id": flow_id,
                "type": "ws_ready",
                "status": 101,
                "subprotocol": None,
            }
        )
        ws = await asyncio.wait_for(connection, 5)
        session = client.app[KEY_TUNNELS][env.service_id]
        flow = session._ws_flows[flow_id]

        await env.tunnel.send_frame(
            {
                "v": 1,
                "id": flow_id,
                "type": "ws_data",
                "opcode": "text",
                "direction": "to_client",
            },
            b"blocked-before-close",
        )
        await asyncio.wait_for(write_started.wait(), 5)
        await env.tunnel.send_frame(
            {"v": 1, "id": flow_id, "type": "ws_close", "code": 4321, "reason": "done"}
        )
        for _ in range(100):
            if flow.remote_closed:
                break
            await asyncio.sleep(0.01)
        assert flow.remote_closed
        assert flow_id in session._ws_flows

        await env.tunnel.close()
        closed = await asyncio.wait_for(ws.receive(), 5)
        assert closed.type == WSMsgType.CLOSE
        assert ws.close_code == 1001
        for _ in range(100):
            if flow._writer_task is None:
                break
            await asyncio.sleep(0.01)
        assert flow._writer_task is None
        assert flow._outbound.empty()
    finally:
        allow_write.set()
        if ws is not None:
            await ws.close()
        await env.aclose()


async def test_client_close_cleans_writer_after_remote_close(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A client close stops a blocked writer even when a remote close is queued."""
    env = await ProxyEnv.create(client, with_bridge=False, ping_interval=None)
    write_started = asyncio.Event()
    allow_write = asyncio.Event()
    original_send_str = web.WebSocketResponse.send_str
    ws = None

    async def paused_send_str(self, data, compress=None):
        if data == "blocked-before-client-close":
            write_started.set()
            await allow_write.wait()
        return await original_send_str(self, data, compress=compress)

    monkeypatch.setattr(web.WebSocketResponse, "send_str", paused_send_str)
    try:
        connection = asyncio.create_task(
            client.ws_connect(env.url("/ws/client"), headers=_origin_headers(env.cookie))
        )
        opened, _data = await env.tunnel.receive_until("ws_open")
        flow_id = opened["id"]
        await env.tunnel.send_frame(
            {
                "v": 1,
                "id": flow_id,
                "type": "ws_ready",
                "status": 101,
                "subprotocol": None,
            }
        )
        ws = await asyncio.wait_for(connection, 5)
        session = client.app[KEY_TUNNELS][env.service_id]
        flow = session._ws_flows[flow_id]

        await env.tunnel.send_frame(
            {
                "v": 1,
                "id": flow_id,
                "type": "ws_data",
                "opcode": "text",
                "direction": "to_client",
            },
            b"blocked-before-client-close",
        )
        await asyncio.wait_for(write_started.wait(), 5)
        await env.tunnel.send_frame(
            {"v": 1, "id": flow_id, "type": "ws_close", "code": 4321, "reason": "done"}
        )
        for _ in range(100):
            if flow.remote_closed:
                break
            await asyncio.sleep(0.01)
        assert flow.remote_closed
        assert flow_id in session._ws_flows

        await asyncio.wait_for(ws.close(code=4400, message=b"client done"), 5)
        for _ in range(100):
            if flow._writer_task is None and flow_id not in session._ws_flows:
                break
            await asyncio.sleep(0.01)
        assert flow.finished
        assert flow._writer_task is None
        assert flow._outbound.empty()
        assert flow_id not in session._ws_flows
    finally:
        allow_write.set()
        if ws is not None:
            await ws.close()
        await env.aclose()


async def test_external_cancellation_wins_after_remote_close_wake(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An external cancellation does not become an ordered remote close."""
    env = await ProxyEnv.create(client, with_bridge=False, ping_interval=None)
    remote_wake_seen = asyncio.Event()
    wrong_close_started = asyncio.Event()
    original_receive = web.WebSocketResponse.receive
    original_close = web.WebSocketResponse.close
    ws = None

    async def pause_after_remote_wake(self, timeout=None):
        try:
            return await original_receive(self, timeout=timeout)
        except asyncio.CancelledError:
            if not remote_wake_seen.is_set():
                remote_wake_seen.set()
                await asyncio.Future()
            raise

    async def block_remote_close(self, *, code=1000, message=b"", drain=True):
        if code == 4321:
            wrong_close_started.set()
            await asyncio.Future()
        return await original_close(self, code=code, message=message, drain=drain)

    monkeypatch.setattr(web.WebSocketResponse, "receive", pause_after_remote_wake)
    monkeypatch.setattr(web.WebSocketResponse, "close", block_remote_close)
    try:
        connection = asyncio.create_task(
            client.ws_connect(env.url("/ws/client"), headers=_origin_headers(env.cookie))
        )
        opened, _data = await env.tunnel.receive_until("ws_open")
        flow_id = opened["id"]
        await env.tunnel.send_frame(
            {
                "v": 1,
                "id": flow_id,
                "type": "ws_ready",
                "status": 101,
                "subprotocol": None,
            }
        )
        ws = await asyncio.wait_for(connection, 5)
        session = client.app[KEY_TUNNELS][env.service_id]
        flow = session._ws_flows[flow_id]
        handler_task = flow._remote_close_waiter
        assert handler_task is not None

        await env.tunnel.send_frame(
            {"v": 1, "id": flow_id, "type": "ws_close", "code": 4321, "reason": "done"}
        )
        await asyncio.wait_for(remote_wake_seen.wait(), 5)
        handler_task.cancel()

        for _ in range(100):
            if flow.finished and flow._writer_task is None and flow_id not in session._ws_flows:
                break
            await asyncio.sleep(0.01)
        assert not wrong_close_started.is_set()
        assert flow.finished
        assert flow._writer_task is None
        assert flow._outbound.empty()
        assert flow_id not in session._ws_flows
    finally:
        if ws is not None:
            await ws.close()
        await env.aclose()


async def test_oversized_message_closes_with_1009(client: TestClient) -> None:
    """Messages over the announced maximum never reach the podium (§7.2).

    Just above the limit the conductor receives the whole message and closes
    the client socket with 1009; far above it aiohttp aborts the transport
    during the upload, so the client observes a dead connection instead of
    the close frame. Both outcomes drop the podium flow with a cancel.
    """
    env = await ProxyEnv.create(client, max_message_bytes=1024 * 1024)
    try:
        # 1.05 MiB: over the announced 1 MiB, under the transport limit —
        # the conductor answers a clean 1009.
        ws = await client.ws_connect(env.url("/ws/client"), headers=_origin_headers(env.cookie))
        await ws.send_bytes(bytes(1050 * 1024))
        msg = await ws.receive()
        assert msg.type == WSMsgType.CLOSE
        assert ws.close_code == 1009
        for _ in range(100):
            if "client_disconnected" in env.bridge.cancels:
                break
            await asyncio.sleep(0.02)
        assert "client_disconnected" in env.bridge.cancels

        # 1.5 MiB: the transport limit cuts the connection mid-upload (the
        # send may raise or land in an aborted socket). The conductor itself
        # must survive and keep serving new client sockets.
        ws2 = await client.ws_connect(env.url("/ws/client"), headers=_origin_headers(env.cookie))
        with contextlib.suppress(ConnectionError, OSError):
            await ws2.send_bytes(bytes(1536 * 1024))
        await ws2.close()
        ws3 = await client.ws_connect(env.url("/ws/client"), headers=_origin_headers(env.cookie))
        await ws3.send_str("still-alive")
        reply = await asyncio.wait_for(ws3.receive(), 5)
        assert reply.data == "echo:still-alive"
        await ws3.close()
    finally:
        await env.aclose()


async def test_subprotocol_negotiation(client: TestClient) -> None:
    """The podium's selected subprotocol reaches the client when it was offered (§7.2)."""
    env = await ProxyEnv.create(client, podium_subprotocols=("chat.v2", "chat.v1"))
    try:
        headers: dict[str, Any] = {
            **_origin_headers(env.cookie),
            "Sec-WebSocket-Protocol": "chat.v1, chat.v2",
        }
        ws = await client.ws_connect(
            env.url("/ws/client"), headers=headers, protocols=("chat.v1", "chat.v2")
        )
        assert ws.protocol == "chat.v1"  # the podium's selection reaches the client
        await ws.send_str("sub")
        assert (await ws.receive()).data == "echo:sub"
        await ws.close()
    finally:
        await env.aclose()


async def test_podium_initiated_close_code_propagates(client: TestClient) -> None:
    """A close frame from the podium side keeps its code client-side (§7.2)."""
    env = await ProxyEnv.create(client)
    try:
        ws = await client.ws_connect(env.url("/ws/client"), headers=_origin_headers(env.cookie))
        await ws.send_str("close:4321")
        msg = await ws.receive()
        assert msg.type == WSMsgType.CLOSE
        assert ws.close_code == 4321
    finally:
        await env.aclose()


async def test_client_initiated_close_code_propagates(client: TestClient) -> None:
    """The client's close code travels to the local podium socket (§7.2)."""
    env = await ProxyEnv.create(client)
    try:
        ws = await client.ws_connect(env.url("/ws/client"), headers=_origin_headers(env.cookie))
        await ws.send_str("keep")
        assert (await ws.receive()).data == "echo:keep"
        await ws.close(code=4400, message=b"client done")
        for _ in range(100):
            if env.podium.ws_close_codes:
                break
            await asyncio.sleep(0.02)
        assert env.podium.ws_close_codes and env.podium.ws_close_codes[-1] == 4400
    finally:
        await env.aclose()


async def test_client_token_close_code_propagates(client: TestClient) -> None:
    """A service client token keeps the close code while its flow is registered."""
    env = await ProxyEnv.create(client)
    try:
        issue_status, issue_body = await create_client_token(client, env.pat, env.service_id)
        assert issue_status == 201
        ws = await client.ws_connect(
            env.url("/ws/client"), headers=bearer_headers(issue_body["client_token"])
        )
        await ws.send_str("keep")
        assert (await ws.receive()).data == "echo:keep"
        await ws.close(code=4401, message=b"client token done")
        for _ in range(100):
            if env.podium.ws_close_codes:
                break
            await asyncio.sleep(0.02)
        assert env.podium.ws_close_codes and env.podium.ws_close_codes[-1] == 4401
    finally:
        await env.aclose()


async def test_ws_handshake_timeout_answers_504(
    client: TestClient, ws_open_timeouts: float
) -> None:
    """No ws_ready within the window: the handshake answers 504 (§7.2)."""
    env = await ProxyEnv.create(client, with_bridge=False)
    try:
        with pytest.raises(WSServerHandshakeError) as info:
            await client.ws_connect(env.url("/ws/client"), headers=_origin_headers(env.cookie))
        assert info.value.status == 504
        header, _data = await env.tunnel.receive_until("cancel", timeout=5)
        assert header["reason"] == "upstream_timeout"
    finally:
        await env.aclose()


async def test_ws_dial_failure_answers_502(client: TestClient) -> None:
    """A podium error frame during ws_open maps to the handshake response (§7.2)."""
    env = await ProxyEnv.create(client, with_bridge=False)
    try:

        async def fail_the_dial() -> None:
            header, _data = await env.tunnel.receive_until("ws_open")
            await env.tunnel.send_frame(
                {
                    "v": 1,
                    "id": header["id"],
                    "type": "error",
                    "code": "upstream_error",
                    "message": "the local websocket dial failed",
                }
            )

        pump = asyncio.create_task(fail_the_dial())
        with pytest.raises(WSServerHandshakeError) as info:
            await client.ws_connect(env.url("/ws/client"), headers=_origin_headers(env.cookie))
        assert info.value.status == 502
        await pump
    finally:
        await env.aclose()


async def test_ws_only_the_two_client_paths_forward(client: TestClient) -> None:
    """/ws/baton and other /ws/* paths never upgrade (§4)."""
    env = await ProxyEnv.create(client)
    try:
        response = await client.get(env.url("/ws/baton"), headers=_origin_headers(env.cookie))
        assert response.status == 403
        response = await client.get(env.url("/ws/bogus"), headers=_origin_headers(env.cookie))
        assert response.status == 403
    finally:
        await env.aclose()
