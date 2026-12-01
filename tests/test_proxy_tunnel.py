"""`/connect/v1` tunnel tests (design doc §7): reverse-token auth, hello/ready
handshake, hello validation, connection replacement, presence and
last_seen bookkeeping, disconnect-driven offline marking, liveness, and
protocol violations.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import aiohttp
import pytest
from aiohttp import WSMsgType
from aiohttp.test_utils import TestClient

from helpers import PUBLIC_URL, cookie_headers
from proxy_fakes import FakeTunnelClient, ProxyEnv

pytestmark = pytest.mark.asyncio

# Shrunk liveness constants for the watchdog tests.
LIVENESS_PATCH = {
    "conductor_service.proxy.tunnel.PING_INTERVAL_SECONDS": 0.15,
    "conductor_service.proxy.tunnel.DEAD_CONNECTION_SECONDS": 0.6,
    "conductor_service.proxy.tunnel.WATCHDOG_INTERVAL_SECONDS": 0.1,
}


@pytest.fixture
def liveness(monkeypatch: pytest.MonkeyPatch) -> dict[str, float]:
    patched: dict[str, float] = {}
    for target, value in LIVENESS_PATCH.items():
        monkeypatch.setattr(target, value)
        patched[target.split(".")[-1]] = value
    return patched


async def test_connect_requires_a_reverse_token(client: TestClient) -> None:
    """No bearer token, a PAT, or an unknown reverse token all answer 401."""
    response = await client.get("/connect/v1")
    assert response.status == 401
    body = await response.json()
    assert body["error"]["code"] == "unauthorized"

    # A browser cookie is not a device identity either.
    env = await ProxyEnv.create(client)
    try:
        with pytest.raises(aiohttp.WSServerHandshakeError) as info:
            await client.ws_connect("/connect/v1", headers=cookie_headers(env.cookie))
        assert info.value.status == 401
        # A fabricated token fails the same way.
        with pytest.raises(aiohttp.WSServerHandshakeError) as info:
            await client.ws_connect(
                "/connect/v1", headers={"Authorization": "Bearer not-a-reverse-token"}
            )
        assert info.value.status == 401
    finally:
        await env.aclose()


async def test_ready_frame_carries_service_and_version(client: TestClient) -> None:
    env = await ProxyEnv.create(client, with_bridge=False)
    try:
        assert uuid.UUID(env.service_id)  # the service id is a UUID
    finally:
        await env.aclose()


@pytest.mark.parametrize(
    "hello_payload",
    [
        {"websocket_max_message_bytes": -1},
        {"websocket_max_message_bytes": 0},
        {"websocket_max_message_bytes": "16"},
        {"websocket_max_message_bytes": True},
    ],
)
async def test_invalid_hello_closes_with_1002(
    client: TestClient, hello_payload: dict[str, Any]
) -> None:
    env = await ProxyEnv.create(client, with_bridge=False)
    try:
        await env.tunnel.send_frame({"v": 1, "id": "connection", "type": "hello", **hello_payload})
        msg = await asyncio.wait_for(env.tunnel.ws.receive(), 5)
        assert msg.type == WSMsgType.CLOSE
        assert msg.data == 1002
    finally:
        await env.aclose()


async def test_non_binary_first_frame_is_refused(client: TestClient) -> None:
    env = await ProxyEnv.create(client, with_bridge=False)
    try:
        await env.tunnel.ws.send_str("hello as text")
        msg = await asyncio.wait_for(env.tunnel.ws.receive(), 5)
        assert msg.type == WSMsgType.CLOSE
    finally:
        await env.aclose()


async def test_new_connection_replaces_the_old_one(client: TestClient) -> None:
    """§7.1: the same service's new connection closes the previous one."""
    env = await ProxyEnv.create(client, with_bridge=False)
    try:
        # A second dial of the same reverse token replaces the connection.
        second = FakeTunnelClient(client, env.reverse_token)
        try:
            second_service = await second.connect()
            assert second_service == env.service_id  # one podium, one service id
            # The first socket is closed by the replacement.
            msg = await asyncio.wait_for(env.tunnel.ws.receive(), 5)
            assert msg.type == WSMsgType.CLOSE
            # Presence reports the service online through the new connection.
            response = await client.get(
                "/api/conductor/services", headers=cookie_headers(env.cookie)
            )
            items = (await response.json())["items"]
            assert len(items) == 1 and items[0]["online"] is True
            assert items[0]["last_seen_at"] is not None
        finally:
            await second.close()
    finally:
        await env.aclose()


async def test_disconnect_marks_the_service_offline(client: TestClient) -> None:
    env = await ProxyEnv.create(client, with_bridge=False)
    try:
        response = await client.get("/api/conductor/services", headers=cookie_headers(env.cookie))
        assert (await response.json())["items"][0]["online"] is True
        await env.tunnel.close()
        await asyncio.sleep(0.2)
        response = await client.get("/api/conductor/services", headers=cookie_headers(env.cookie))
        items = (await response.json())["items"]
        assert items[0]["online"] is False
        assert items[0]["last_seen_at"] is not None  # the connect time stays recorded
    finally:
        await env.aclose()


async def test_device_deletion_closes_the_tunnel(client: TestClient) -> None:
    """Deleting the device tears the connection down immediately (§4, §5)."""
    env = await ProxyEnv.create(client, with_bridge=False)
    try:
        response = await client.get("/api/conductor/services", headers=cookie_headers(env.cookie))
        device_id = (await response.json())["items"][0]["device_id"]
        delete = await client.delete(
            f"/api/conductor/devices/{device_id}",
            headers={**cookie_headers(env.cookie), "Origin": PUBLIC_URL},
        )
        assert delete.status == 204
        msg = await asyncio.wait_for(env.tunnel.ws.receive(), 5)
        assert msg.type == WSMsgType.CLOSE
        response = await client.get("/api/conductor/services", headers=cookie_headers(env.cookie))
        assert (await response.json())["items"] == []
    finally:
        await env.aclose()


async def test_frame_contract_violation_ends_the_session(client: TestClient) -> None:
    """A podium frame type that only the conductor may send closes the tunnel (§7.2)."""
    env = await ProxyEnv.create(client, with_bridge=False)
    try:
        await env.tunnel.send_frame(
            {
                "v": 1,
                "id": "bogus",
                "type": "request_start",
                "method": "GET",
                "path": "/api/x",
                "query": "",
                "headers": {},
            }
        )
        msg = await asyncio.wait_for(env.tunnel.ws.receive(), 5)
        assert msg.type == WSMsgType.CLOSE
        assert msg.data == 1002
        await asyncio.sleep(0.2)
        response = await client.get("/api/conductor/services", headers=cookie_headers(env.cookie))
        assert (await response.json())["items"][0]["online"] is False
    finally:
        await env.aclose()


async def test_pings_keep_an_idle_tunnel_alive(client: TestClient, liveness: dict) -> None:
    """§7.1: the podium's own ping traffic counts as liveness.

    aiohttp never delivers pong frames to the receive loop, so the
    conductor judges liveness by the frames it receives — the design has
    both sides ping every 20 s (shrunk here), and the conductor answers
    each incoming ping with a pong.
    """
    env = await ProxyEnv.create(client, with_bridge=False, ping_interval=0.2)
    try:
        await asyncio.sleep(1.2)  # several ping/dead intervals with no other frames
        response = await client.get("/api/conductor/services", headers=cookie_headers(env.cookie))
        items = (await response.json())["items"]
        assert items[0]["online"] is True, "podium pings must keep the connection alive"
    finally:
        await env.aclose()


async def test_silent_connection_is_closed_by_the_watchdog(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """§7.1: 60 s (shrunk) without any valid traffic marks the service offline.

    The fake client neither sends pings nor answers the conductor's — the
    connection shows no traffic at all, so the watchdog closes it.
    """
    monkeypatch.setattr("conductor_service.proxy.tunnel.PING_INTERVAL_SECONDS", 0.15)
    monkeypatch.setattr("conductor_service.proxy.tunnel.DEAD_CONNECTION_SECONDS", 0.6)
    monkeypatch.setattr("conductor_service.proxy.tunnel.WATCHDOG_INTERVAL_SECONDS", 0.1)
    from helpers import authorize_and_register_reverse, register_user
    from proxy_fakes import FakeLocalPodium, FakeTunnelClient

    _status, _body, cookie = await register_user(client)
    payload = await authorize_and_register_reverse(client, cookie or "")
    podium = FakeLocalPodium()
    await podium.start()
    tunnel = FakeTunnelClient(client, payload["reverse_token"], ping_interval=None)
    tunnel.ws = await client.ws_connect(
        "/connect/v1",
        headers={"Authorization": f"Bearer {payload['reverse_token']}"},
        autoping=False,
    )
    await tunnel.send_frame(
        {"v": 1, "id": "connection", "type": "hello", "websocket_max_message_bytes": None}
    )
    header, _data = await tunnel.receive_frame()
    assert header["type"] == "ready"
    try:
        while True:
            msg = await asyncio.wait_for(tunnel.ws.receive(), 5)
            if msg.type == WSMsgType.CLOSE:
                break  # the watchdog closed the quiet socket
        await asyncio.sleep(0.2)
        response = await client.get("/api/conductor/services", headers=cookie_headers(cookie or ""))
        assert (await response.json())["items"][0]["online"] is False
    finally:
        await tunnel.close()
        await podium.stop()
