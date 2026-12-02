"""Service credential issuance, isolation, replacement, and active-flow revocation tests."""

from __future__ import annotations

import asyncio
import secrets

import aiohttp
import pytest
from aiohttp import WSMsgType, web
from aiohttp.test_utils import TestClient

from conductor_service.access import ClientFlowGate
from conductor_service.keys import KEY_DB
from conductor_service.proxy.tunnel import KEY_TUNNELS, TunnelSession
from conductor_service.security import sha256_digest
from helpers import (
    authorize_and_register_reverse,
    bearer_headers,
    cookie_headers,
    cookie_origin_headers,
    create_client_token,
    create_reverse_token,
    register_user,
    run_device_authorization,
)
from proxy_fakes import FakeTunnelClient, ProxyEnv

pytestmark = pytest.mark.asyncio


def pause_first_client_flow_send(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[asyncio.Event, asyncio.Event]:
    """Pause the first guarded send before it acquires the validity lock."""
    original_run = ClientFlowGate.run
    send_waiting = asyncio.Event()
    allow_send = asyncio.Event()
    first_call = True

    async def paused_run(self, operation):
        nonlocal first_call
        if first_call:
            first_call = False
            send_waiting.set()
            await allow_send.wait()
        return await original_run(self, operation)

    monkeypatch.setattr(ClientFlowGate, "run", paused_run)
    return send_waiting, allow_send


async def test_reverse_token_registration_is_repeatable_and_replaces_the_old_token(
    client: TestClient,
) -> None:
    cookie = (await register_user(client))[2]
    login = await run_device_authorization(client, cookie or "", device_name="Build Host")
    registration_key = secrets.token_urlsafe(32)

    first_status, first, _ = await create_reverse_token(
        client, login["token"], "Build Host", registration_key
    )
    assert first_status == 201
    first_tunnel = FakeTunnelClient(client, first["reverse_token"])
    assert await first_tunnel.connect() == first["service_id"]
    for _ in range(100):
        if first["service_id"] in client.app[KEY_TUNNELS]:
            break
        await asyncio.sleep(0.01)

    second_status, second, _ = await create_reverse_token(
        client, login["token"], "Renamed Build Host", registration_key
    )
    assert second_status == 200
    assert second["device_id"] == first["device_id"]
    assert second["service_id"] == first["service_id"]
    assert second["reverse_token"] != first["reverse_token"]
    assert (await first_tunnel.ws.receive()).type == WSMsgType.CLOSE

    with pytest.raises(aiohttp.WSServerHandshakeError) as rejected:
        await client.ws_connect("/connect/v1", headers=bearer_headers(first["reverse_token"]))
    assert rejected.value.status == 401

    replacement = FakeTunnelClient(client, second["reverse_token"])
    try:
        assert await replacement.connect() == first["service_id"]
    finally:
        await replacement.close()
        await first_tunnel.close()

    row = await client.app[KEY_DB].pool.fetchrow(
        "SELECT token_hash, registration_key_hash, name FROM devices WHERE id = $1",
        first["device_id"],
    )
    assert bytes(row["token_hash"]) == sha256_digest(second["reverse_token"])
    assert bytes(row["registration_key_hash"]) == sha256_digest(registration_key)
    assert row["name"] == "Renamed Build Host"


async def test_service_tokens_accept_only_their_intended_credentials_and_service(
    client: TestClient,
) -> None:
    cookie = (await register_user(client))[2]
    first = await authorize_and_register_reverse(client, cookie or "", "First Host")
    second_status, second, _ = await create_reverse_token(client, first["pat"], "Second Host")
    assert second_status == 201

    issue_status, issued = await create_client_token(client, first["pat"], first["service_id"])
    assert issue_status == 201
    assert issued["service_id"] == first["service_id"]
    assert len(issued["client_token"]) == 43
    pat_expires_at = await client.app[KEY_DB].pool.fetchval(
        "SELECT expires_at FROM app_tokens WHERE token_hash = $1", sha256_digest(first["pat"])
    )
    assert issued["expires_at"] <= pat_expires_at

    own = await client.get(
        f"/p/{first['service_id']}/api/x", headers=bearer_headers(issued["client_token"])
    )
    assert own.status == 503
    wrong_service = await client.get(
        f"/p/{second['service_id']}/api/x", headers=bearer_headers(issued["client_token"])
    )
    assert wrong_service.status == 404

    for credential in (first["pat"], first["reverse_token"]):
        rejected = await client.get(
            f"/p/{first['service_id']}/api/x", headers=bearer_headers(credential)
        )
        assert rejected.status == 401
        assert rejected.headers["WWW-Authenticate"] == 'Bearer realm="conductor-proxy"'
    no_cookie_fallback = await client.get(
        f"/p/{first['service_id']}/api/x",
        headers={**cookie_headers(cookie or ""), **bearer_headers(first["pat"])},
    )
    assert no_cookie_fallback.status == 401

    other_cookie = (await register_user(client, email="other@example.com"))[2]
    other_login = await run_device_authorization(client, other_cookie or "", "Other Host")
    foreign_status, _foreign = await create_client_token(
        client, other_login["token"], first["service_id"]
    )
    assert foreign_status == 404


async def test_registration_key_owned_by_another_account_is_not_visible(
    client: TestClient,
) -> None:
    cookie_a = (await register_user(client, email="a@example.com"))[2]
    cookie_b = (await register_user(client, email="b@example.com"))[2]
    pat_a = (await run_device_authorization(client, cookie_a or ""))["token"]
    pat_b = (await run_device_authorization(client, cookie_b or ""))["token"]
    key = secrets.token_urlsafe(32)
    assert (await create_reverse_token(client, pat_a, registration_key=key))[0] == 201
    status, body, _ = await create_reverse_token(client, pat_b, registration_key=key)
    assert status == 404
    assert body["error"]["code"] == "not_found"


async def test_service_token_requests_reject_invalid_fields_and_credential_roles(
    client: TestClient,
) -> None:
    cookie = (await register_user(client))[2]
    login = await run_device_authorization(client, cookie or "")
    without_pat = await client.post(
        "/api/conductor/reverse-tokens",
        json={"device_name": "Host", "registration_key": secrets.token_urlsafe(32)},
        headers=cookie_origin_headers(cookie or ""),
    )
    assert without_pat.status == 401
    bad_key = await client.post(
        "/api/conductor/reverse-tokens",
        json={"device_name": "Host", "registration_key": "short"},
        headers=bearer_headers(login["token"]),
    )
    assert bad_key.status == 400
    unknown_field = await client.post(
        "/api/conductor/reverse-tokens",
        json={
            "device_name": "Host",
            "registration_key": secrets.token_urlsafe(32),
            "user_id": "not-accepted",
        },
        headers=bearer_headers(login["token"]),
    )
    assert unknown_field.status == 400

    registered_status, registered, _ = await create_reverse_token(client, login["token"])
    assert registered_status == 201
    bad_uuid = await client.post(
        "/api/conductor/services/not-a-uuid/client-tokens",
        headers=bearer_headers(login["token"]),
    )
    assert bad_uuid.status == 400
    attached_field = await client.post(
        f"/api/conductor/services/{registered['service_id']}/client-tokens",
        json={"unexpected": True},
        headers=bearer_headers(login["token"]),
    )
    assert attached_field.status == 400


async def test_pat_revocation_closes_its_http_and_websocket_flows_only(
    client: TestClient,
) -> None:
    env = await ProxyEnv.create(client)
    try:
        status, issued = await create_client_token(client, env.pat, env.service_id)
        assert status == 201
        headers = bearer_headers(issued["client_token"])
        ws = await client.ws_connect(env.url("/ws/client"), headers=headers)
        await ws.send_str("before-revoke")
        assert (await ws.receive()).data == "echo:before-revoke"

        env.podium.slow["/api/slow"] = 10
        pending_http = asyncio.create_task(client.get(env.url("/api/slow"), headers=headers))
        tunnel = client.app[KEY_TUNNELS][env.service_id]
        for _ in range(100):
            if tunnel.in_flight >= 2:
                break
            await asyncio.sleep(0.01)
        assert tunnel.in_flight >= 2

        revoked = await client.delete(
            "/api/conductor/app-tokens/current", headers=bearer_headers(env.pat)
        )
        assert revoked.status == 204
        assert (await asyncio.wait_for(ws.receive(), 5)).type == WSMsgType.CLOSE
        assert ws.close_code == 1008
        assert (await asyncio.wait_for(pending_http, 5)).status == 503

        browser_response = await client.get(
            env.url("/api/echo"), headers=cookie_headers(env.cookie)
        )
        assert browser_response.status == 200
        assert env.service_id in client.app[KEY_TUNNELS]
    finally:
        await env.aclose()


async def test_pat_revocation_before_http_start_prevents_forwarding(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = await ProxyEnv.create(client, with_bridge=False)
    try:
        status, issued = await create_client_token(client, env.pat, env.service_id)
        assert status == 201
        send_waiting, allow_send = pause_first_client_flow_send(monkeypatch)
        pending = asyncio.create_task(
            client.get(env.url("/api/echo"), headers=bearer_headers(issued["client_token"]))
        )
        await asyncio.wait_for(send_waiting.wait(), 5)
        revoked = await client.delete(
            "/api/conductor/app-tokens/current", headers=bearer_headers(env.pat)
        )
        assert revoked.status == 204
        allow_send.set()
        response = await asyncio.wait_for(pending, 5)
        assert response.status == 401
        with pytest.raises(TimeoutError):
            await env.tunnel.receive_until("request_start", timeout=0.2)
    finally:
        await env.aclose()


async def test_pat_revocation_before_ws_open_prevents_forwarding(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = await ProxyEnv.create(client, with_bridge=False)
    try:
        status, issued = await create_client_token(client, env.pat, env.service_id)
        assert status == 201
        send_waiting, allow_send = pause_first_client_flow_send(monkeypatch)
        pending = asyncio.create_task(
            client.ws_connect(env.url("/ws/client"), headers=bearer_headers(issued["client_token"]))
        )
        await asyncio.wait_for(send_waiting.wait(), 5)
        revoked = await client.delete(
            "/api/conductor/app-tokens/current", headers=bearer_headers(env.pat)
        )
        assert revoked.status == 204
        allow_send.set()
        with pytest.raises(aiohttp.WSServerHandshakeError) as rejected:
            await asyncio.wait_for(pending, 5)
        assert rejected.value.status == 401
        with pytest.raises(TimeoutError):
            await env.tunnel.receive_until("ws_open", timeout=0.2)
    finally:
        await env.aclose()


async def test_pat_revocation_while_ws_data_waits_still_closes_with_1008(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_run = ClientFlowGate.run
    data_waiting = asyncio.Event()
    allow_data = asyncio.Event()
    call_count = 0

    async def pause_second_run(self, operation):
        nonlocal call_count
        call_count += 1
        if call_count == 2:
            data_waiting.set()
            await allow_data.wait()
        return await original_run(self, operation)

    monkeypatch.setattr(ClientFlowGate, "run", pause_second_run)
    env = await ProxyEnv.create(client)
    try:
        status, issued = await create_client_token(client, env.pat, env.service_id)
        assert status == 201
        ws = await client.ws_connect(
            env.url("/ws/client"), headers=bearer_headers(issued["client_token"])
        )
        await ws.send_str("must-not-forward")
        await asyncio.wait_for(data_waiting.wait(), 5)
        revoked = await client.delete(
            "/api/conductor/app-tokens/current", headers=bearer_headers(env.pat)
        )
        assert revoked.status == 204
        close = await asyncio.wait_for(ws.receive(), 5)
        assert close.type == WSMsgType.CLOSE
        assert ws.close_code == 1008
    finally:
        allow_data.set()
        await env.aclose()


async def test_pat_revocation_cancels_a_blocked_http_tunnel_send(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = await ProxyEnv.create(client, with_bridge=False)
    send_blocked = asyncio.Event()
    allow_send = asyncio.Event()
    original_send_frame = TunnelSession.send_frame

    async def blocked_send_frame(self, header, data=b""):
        if header["type"] == "request_start":
            send_blocked.set()
            await allow_send.wait()
        await original_send_frame(self, header, data)

    monkeypatch.setattr(TunnelSession, "send_frame", blocked_send_frame)
    try:
        status, issued = await create_client_token(client, env.pat, env.service_id)
        assert status == 201
        pending = asyncio.create_task(
            client.get(env.url("/api/echo"), headers=bearer_headers(issued["client_token"]))
        )
        await asyncio.wait_for(send_blocked.wait(), 5)

        revoked = await asyncio.wait_for(
            client.delete("/api/conductor/app-tokens/current", headers=bearer_headers(env.pat)),
            1,
        )
        assert revoked.status == 204
        assert (await asyncio.wait_for(pending, 5)).status == 401
        with pytest.raises(TimeoutError):
            await env.tunnel.receive_until("request_start", timeout=0.2)
    finally:
        allow_send.set()
        await env.aclose()


async def test_pat_revocation_cancels_a_blocked_websocket_tunnel_send(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = await ProxyEnv.create(client)
    send_blocked = asyncio.Event()
    allow_send = asyncio.Event()
    original_send_frame = TunnelSession.send_frame
    try:
        status, issued = await create_client_token(client, env.pat, env.service_id)
        assert status == 201
        ws = await client.ws_connect(
            env.url("/ws/client"), headers=bearer_headers(issued["client_token"])
        )

        async def blocked_send_frame(self, header, data=b""):
            if header["type"] == "ws_data":
                send_blocked.set()
                await allow_send.wait()
            await original_send_frame(self, header, data)

        monkeypatch.setattr(TunnelSession, "send_frame", blocked_send_frame)
        await ws.send_str("must-not-forward")
        await asyncio.wait_for(send_blocked.wait(), 5)

        revoked = await asyncio.wait_for(
            client.delete("/api/conductor/app-tokens/current", headers=bearer_headers(env.pat)),
            1,
        )
        assert revoked.status == 204
        close = await asyncio.wait_for(ws.receive(), 5)
        assert close.type == WSMsgType.CLOSE
        assert ws.close_code == 1008
    finally:
        allow_send.set()
        await env.aclose()


async def test_pat_revocation_during_remote_close_still_uses_1008(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Authorization invalidation replaces a remote close that has not been sent yet."""
    env = await ProxyEnv.create(client, with_bridge=False)
    close_started = asyncio.Event()
    allow_remote_close = asyncio.Event()
    original_close = web.WebSocketResponse.close
    ws = None

    async def paused_close(self, *, code=1000, message=b"", drain=True):
        if code == 4321:
            close_started.set()
            await allow_remote_close.wait()
        return await original_close(self, code=code, message=message, drain=drain)

    monkeypatch.setattr(web.WebSocketResponse, "close", paused_close)
    try:
        status, issued = await create_client_token(client, env.pat, env.service_id)
        assert status == 201
        connection = asyncio.create_task(
            client.ws_connect(env.url("/ws/client"), headers=bearer_headers(issued["client_token"]))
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
        ws = await asyncio.wait_for(connection, 5)
        await env.tunnel.send_frame(
            {
                "v": 1,
                "id": opened["id"],
                "type": "ws_close",
                "code": 4321,
                "reason": "remote close",
            }
        )
        await asyncio.wait_for(close_started.wait(), 5)

        revoked = await asyncio.wait_for(
            client.delete("/api/conductor/app-tokens/current", headers=bearer_headers(env.pat)),
            1,
        )
        assert revoked.status == 204
        closed = await asyncio.wait_for(ws.receive(), 5)
        assert closed.type == WSMsgType.CLOSE
        assert ws.close_code == 1008
    finally:
        allow_remote_close.set()
        if ws is not None:
            await ws.close()
        await env.aclose()


async def test_pat_revocation_cuts_a_finished_http_response_still_writing(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = await ProxyEnv.create(client, with_bridge=False)
    write_blocked = asyncio.Event()
    allow_write = asyncio.Event()
    payload = b"queued-response-data"
    original_write = web.StreamResponse.write

    async def blocked_write(self, data):
        if data == payload:
            write_blocked.set()
            await allow_write.wait()
        return await original_write(self, data)

    monkeypatch.setattr(web.StreamResponse, "write", blocked_write)
    try:
        status, issued = await create_client_token(client, env.pat, env.service_id)
        assert status == 201
        pending = asyncio.create_task(
            client.get(env.url("/api/echo"), headers=bearer_headers(issued["client_token"]))
        )
        request_start, _data = await env.tunnel.receive_until("request_start")
        await env.tunnel.receive_until("request_end")
        flow_id = request_start["id"]
        await env.tunnel.send_frame(
            {
                "v": 1,
                "id": flow_id,
                "type": "response_start",
                "status": 200,
                "headers": {"Content-Type": "application/octet-stream"},
            }
        )
        response = await asyncio.wait_for(pending, 5)
        assert response.status == 200
        await env.tunnel.send_frame({"v": 1, "id": flow_id, "type": "response_data"}, payload)
        await asyncio.wait_for(write_blocked.wait(), 5)
        await env.tunnel.send_frame({"v": 1, "id": flow_id, "type": "response_end"})
        for _ in range(100):
            if client.app[KEY_TUNNELS][env.service_id].in_flight == 0:
                break
            await asyncio.sleep(0.01)
        assert client.app[KEY_TUNNELS][env.service_id].in_flight == 0

        revoked = await asyncio.wait_for(
            client.delete("/api/conductor/app-tokens/current", headers=bearer_headers(env.pat)),
            1,
        )
        assert revoked.status == 204
        with pytest.raises(
            (aiohttp.ClientPayloadError, aiohttp.ServerDisconnectedError, ConnectionError)
        ):
            await response.read()
    finally:
        allow_write.set()
        await env.aclose()


async def test_client_token_expiry_closes_websocket_with_policy_code(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("conductor_service.api.service_tokens.CLIENT_TOKEN_SECONDS", 3)
    env = await ProxyEnv.create(client)
    try:
        status, issued = await create_client_token(client, env.pat, env.service_id)
        assert status == 201
        ws = await client.ws_connect(
            env.url("/ws/terminal"), headers=bearer_headers(issued["client_token"])
        )
        assert (await asyncio.wait_for(ws.receive(), 5)).type == WSMsgType.CLOSE
        assert ws.close_code == 1008
        assert env.service_id in client.app[KEY_TUNNELS]
    finally:
        await env.aclose()


async def test_device_deletion_closes_client_websocket_and_reverse_tunnel(
    client: TestClient,
) -> None:
    env = await ProxyEnv.create(client)
    try:
        status, issued = await create_client_token(client, env.pat, env.service_id)
        assert status == 201
        ws = await client.ws_connect(
            env.url("/ws/client"), headers=bearer_headers(issued["client_token"])
        )
        listing = await client.get("/api/conductor/services", headers=cookie_headers(env.cookie))
        device_id = (await listing.json())["items"][0]["device_id"]
        deleted = await client.delete(
            f"/api/conductor/devices/{device_id}",
            headers=cookie_origin_headers(env.cookie),
        )
        assert deleted.status == 204
        assert (await asyncio.wait_for(ws.receive(), 5)).type == WSMsgType.CLOSE
        assert ws.close_code == 1008
        tunnel_close = await asyncio.wait_for(env.tunnel.ws.receive(), 5)
        assert tunnel_close.type in (WSMsgType.CLOSE, WSMsgType.CLOSED)
        assert await client.app[KEY_DB].pool.fetchval("SELECT COUNT(*) FROM client_tokens") == 0
    finally:
        await env.aclose()


async def test_replaced_token_cannot_finish_a_paused_tunnel_registration(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    cookie = (await register_user(client))[2]
    login = await run_device_authorization(client, cookie or "")
    key = secrets.token_urlsafe(32)
    first_status, first, _ = await create_reverse_token(
        client, login["token"], registration_key=key
    )
    assert first_status == 201

    original_exchange = TunnelSession.exchange_hello
    hello_checked = asyncio.Event()
    continue_registration = asyncio.Event()

    async def paused_exchange(session: TunnelSession, service_id: str) -> int | None:
        result = await original_exchange(session, service_id)
        hello_checked.set()
        await continue_registration.wait()
        return result

    monkeypatch.setattr(TunnelSession, "exchange_hello", paused_exchange)
    old = FakeTunnelClient(client, first["reverse_token"])
    await old.connect()
    await asyncio.wait_for(hello_checked.wait(), 5)

    retry_status, retry, _ = await create_reverse_token(
        client, login["token"], registration_key=key
    )
    assert retry_status == 200
    continue_registration.set()
    assert (await asyncio.wait_for(old.ws.receive(), 5)).type == WSMsgType.CLOSE
    await asyncio.sleep(0.05)
    assert first["service_id"] not in client.app[KEY_TUNNELS]
    assert retry["service_id"] == first["service_id"]
    await old.close()
