"""Managed Team Podium descriptor and authenticated proxy tests."""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import UTC, datetime

import pytest
from aiohttp import ClientError, WSServerHandshakeError, web
from aiohttp.test_utils import TestClient, TestServer
from tests.helpers import bearer_headers, cookie_headers, cookie_origin_headers, register_user

from conductor_service.config import Config
from conductor_service.keys import KEY_DB
from conductor_service.server import create_app
from conductor_service.team_delivery import ManagedInstanceConnection

PREFIX = "/api/conductor/team/v1"


async def _runtime(
    client: TestClient, team_id: str, instance_count: int
) -> tuple[uuid.UUID, list[str]]:
    image_id = uuid.uuid4()
    cluster_id = uuid.uuid4()
    now = datetime.now(UTC)
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO team_images("
        " id, team_id, base_image_id, name, reference, architecture,"
        " runtime_contract_version, podium_version, baton_version, provider_versions,"
        " enabled, created_at)"
        " VALUES ($1, NULL, NULL, 'Official', $2, 'amd64', 1, '1.0', '1.0',"
        " $3, true, $4)",
        image_id,
        f"registry.example.test/runtime@sha256:{image_id.hex:0<64}",
        json.dumps({"codex": "1.0", "opencode": "1.0"}),
        now,
    )
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO team_runtime_clusters("
        " team_id, id, image_id, replicas, desired_replicas, max_baton_processes,"
        " state_storage, state, created_at, updated_at)"
        " VALUES ($1, $2, $3, $4, $4, 10, $5, 'ready', $6, $6)",
        uuid.UUID(team_id),
        cluster_id,
        image_id,
        instance_count,
        json.dumps({"mode": "team_shared"}),
        now,
    )
    instance_ids = [str(uuid.uuid4()) for _ in range(instance_count)]
    await client.app[KEY_DB].pool.executemany(
        "INSERT INTO team_runtime_instances("
        " team_id, id, cluster_id, ordinal, admission_state, boot_id, pod_uid, state,"
        " first_ready_at, observed_admitted_turns, observed_at, created_at, updated_at)"
        " VALUES ($1, $2, $3, $4, 'active', $5, $6, 'ready', $7, 0, $7, $7, $7)",
        [
            (
                uuid.UUID(team_id),
                uuid.UUID(instance_id),
                cluster_id,
                ordinal,
                uuid.uuid4(),
                f"pod-{ordinal}",
                now,
            )
            for ordinal, instance_id in enumerate(instance_ids)
        ],
    )
    return cluster_id, instance_ids


async def _upstream(
    marker: str,
) -> tuple[TestServer, list[tuple[str, str]], asyncio.Event, asyncio.Event]:
    requests: list[tuple[str, str]] = []
    slow_started = asyncio.Event()
    slow_release = asyncio.Event()
    app = web.Application()

    async def static(request: web.Request) -> web.Response:
        requests.append((request.method, request.path))
        return web.Response(text=f"web-{marker}")

    async def api(request: web.Request) -> web.StreamResponse:
        requests.append((request.method, request.path))
        if request.path == "/api/slow":
            response = web.StreamResponse(headers={"Content-Type": "application/octet-stream"})
            await response.prepare(request)
            await response.write(b"first")
            slow_started.set()
            await slow_release.wait()
            try:
                await response.write(b"second")
                await response.write_eof()
            except (ConnectionError, RuntimeError):
                pass
            return response
        return web.json_response(
            {
                "marker": marker,
                "authorization": request.headers.get("Authorization"),
                "cookie": request.headers.get("Cookie"),
            }
        )

    async def websocket(request: web.Request) -> web.WebSocketResponse:
        socket = web.WebSocketResponse()
        await socket.prepare(request)
        await socket.send_str(f"event-{marker}")
        async for message in socket:
            if message.type == web.WSMsgType.TEXT:
                await socket.send_str(f"{marker}:{message.data}")
            elif message.type == web.WSMsgType.BINARY:
                await socket.send_bytes(message.data)
        return socket

    app.router.add_get("/web/{tail:.*}", static)
    app.router.add_route("*", "/api/{tail:.*}", api)
    app.router.add_get("/ws/client", websocket)
    server = TestServer(app)
    await server.start_server()
    return server, requests, slow_started, slow_release


async def _iam_credential(
    client: TestClient, team_id: str, cookie: str, permissions: list[str]
) -> tuple[str, str, str]:
    account_response = await client.post(
        f"{PREFIX}/teams/{team_id}/iam-accounts",
        json={"name": uuid.uuid4().hex, "permissions": permissions},
        headers=cookie_origin_headers(cookie),
    )
    assert account_response.status == 201
    account_id = (await account_response.json())["id"]
    credential_response = await client.post(
        f"{PREFIX}/teams/{team_id}/iam-accounts/{account_id}/credentials",
        json={"ttl_seconds": 3600},
        headers=cookie_origin_headers(cookie),
    )
    assert credential_response.status == 201
    credential = await credential_response.json()
    return account_id, credential["credential"]["id"], credential["token"]


@pytest.mark.asyncio
async def test_team_podium_descriptors_http_websocket_and_gateway(
    service_config: Config,
) -> None:
    first_upstream, first_requests, _first_slow_started, first_slow_release = await _upstream(
        "first"
    )
    second_upstream, second_requests, _second_slow_started, second_slow_release = await _upstream(
        "second"
    )
    addresses: dict[str, str] = {}

    async def resolver(team_id: str, instance_id: str) -> ManagedInstanceConnection | None:
        assert team_id
        base_url = addresses.get(instance_id)
        return ManagedInstanceConnection(base_url, "private") if base_url else None

    try:
        app = create_app(
            service_config,
            start_team_scheduler=False,
            resolve_managed_instance=resolver,
        )
        async with TestClient(TestServer(app)) as client:
            status, user, cookie = await register_user(client)
            assert status == 201 and cookie is not None
            team_id = str(
                await client.app[KEY_DB].pool.fetchval(
                    "SELECT team_id FROM team_memberships WHERE user_id = $1", user["user"]["id"]
                )
            )
            _cluster_id, instance_ids = await _runtime(client, team_id, 2)
            addresses.update(
                {
                    instance_ids[0]: str(first_upstream.make_url("")).rstrip("/"),
                    instance_ids[1]: str(second_upstream.make_url("")).rstrip("/"),
                }
            )

            descriptors = await client.get(
                f"{PREFIX}/teams/{team_id}/podiums", headers=cookie_headers(cookie)
            )
            assert descriptors.status == 200
            body = await descriptors.json()
            assert [item["proxy_target_id"] for item in body["items"]] == instance_ids
            assert body["items"][0]["web_url"].endswith(f"/p/{instance_ids[0]}/web/")
            assert body["items"][0]["task_gateway_base"].endswith(f"{PREFIX}/teams/{team_id}")

            web_response = await client.get(
                f"/p/{instance_ids[0]}/web/app.js", headers=cookie_headers(cookie)
            )
            assert web_response.status == 200
            assert await web_response.text() == "web-first"

            first_read = await client.get(
                f"/p/{instance_ids[0]}/api/sessions", headers=cookie_headers(cookie)
            )
            second_read = await client.get(
                f"/p/{instance_ids[1]}/api/sessions", headers=cookie_headers(cookie)
            )
            assert (await first_read.json()) == {
                "marker": "first",
                "authorization": None,
                "cookie": None,
            }
            assert (await second_read.json())["marker"] == "second"

            blocked = await client.post(
                f"/p/{instance_ids[0]}/api/sessions",
                json={"prompt": "must use the Team gateway"},
                headers=cookie_origin_headers(cookie),
            )
            assert blocked.status == 403
            assert (await blocked.json())["error"]["code"] == "team_gateway_required"
            assert ("POST", "/api/sessions") not in first_requests

            queue_run = await client.post(
                f"/p/{instance_ids[0]}/api/sessions/session-1/queue/item-1/run",
                headers=cookie_origin_headers(cookie),
            )
            assert queue_run.status == 403
            assert (await queue_run.json())["error"]["code"] == "team_gateway_required"
            assert ("POST", "/api/sessions/session-1/queue/item-1/run") not in first_requests

            unknown_write = await client.post(
                f"/p/{instance_ids[0]}/api/run-task",
                headers=cookie_origin_headers(cookie),
            )
            assert unknown_write.status == 403
            unknown_error = await unknown_write.json()
            assert unknown_error["error"]["code"] == "team_proxy_write_not_allowed"
            assert ("POST", "/api/run-task") not in first_requests

            allowed_write = await client.post(
                f"/p/{instance_ids[0]}/api/opened-sessions",
                json={"session_id": "example"},
                headers=cookie_origin_headers(cookie),
            )
            assert allowed_write.status == 200
            assert ("POST", "/api/opened-sessions") in first_requests

            private = await client.get(
                f"/p/{instance_ids[0]}/api/managed/v1/runtime",
                headers=cookie_headers(cookie),
            )
            assert private.status == 403
            with pytest.raises(WSServerHandshakeError) as terminal_error:
                await client.ws_connect(
                    f"/p/{instance_ids[0]}/ws/terminal",
                    headers={**cookie_headers(cookie), "Origin": service_config.public_url},
                )
            assert terminal_error.value.status == 403

            socket = await client.ws_connect(
                f"/p/{instance_ids[1]}/ws/client",
                headers={**cookie_headers(cookie), "Origin": service_config.public_url},
            )
            assert (await socket.receive_str()) == "event-second"
            await socket.send_str("hello")
            assert (await socket.receive_str()) == "second:hello"
            await socket.close()
            assert ("GET", "/api/sessions") in second_requests

            endpoint_response = await client.post(
                f"{PREFIX}/teams/{team_id}/llm-endpoints",
                json={
                    "name": "Gateway endpoint",
                    "provider": "codex",
                    "auth_mode": "token",
                    "protocol": "openai_responses",
                    "base_url": "https://llm.example.test/v1",
                    "models": ["model-a"],
                    "api_key": "test-key",
                },
                headers=cookie_origin_headers(cookie),
            )
            assert endpoint_response.status == 201
            endpoint_id = (await endpoint_response.json())["id"]
            accepted = await client.post(
                f"{PREFIX}/teams/{team_id}/sessions",
                json={
                    "llm_endpoint_id": endpoint_id,
                    "model": "model-a",
                    "first_task": {"text": "accepted by gateway"},
                },
                headers={
                    **cookie_origin_headers(cookie),
                    "Idempotency-Key": "team-proxy-gateway-test",
                },
            )
            assert accepted.status == 202, await accepted.text()
    finally:
        first_slow_release.set()
        second_slow_release.set()
        await first_upstream.close()
        await second_upstream.close()


@pytest.mark.asyncio
async def test_team_proxy_authorization_and_iam_revocation(service_config: Config) -> None:
    upstream, requests, slow_started, slow_release = await _upstream("auth")
    addresses: dict[str, str] = {}

    async def resolver(_team_id: str, instance_id: str) -> ManagedInstanceConnection | None:
        return ManagedInstanceConnection(addresses[instance_id], "private")

    try:
        app = create_app(
            service_config,
            start_team_scheduler=False,
            resolve_managed_instance=resolver,
        )
        async with TestClient(TestServer(app)) as client:
            _, owner, owner_cookie = await register_user(client, email="owner@example.com")
            assert owner_cookie is not None
            team_id = str(
                await client.app[KEY_DB].pool.fetchval(
                    "SELECT team_id FROM team_memberships WHERE user_id = $1",
                    owner["user"]["id"],
                )
            )
            _cluster_id, instance_ids = await _runtime(client, team_id, 1)
            instance_id = instance_ids[0]
            addresses[instance_id] = str(upstream.make_url("")).rstrip("/")

            unauthenticated = await client.get(f"/p/{instance_id}/api/sessions")
            assert unauthenticated.status == 401

            _, _outsider, outsider_cookie = await register_user(
                client, email="outsider@example.com"
            )
            assert outsider_cookie is not None
            hidden = await client.get(
                f"/p/{instance_id}/api/sessions", headers=cookie_headers(outsider_cookie)
            )
            assert hidden.status == 404

            _read_account_id, _read_id, read_token = await _iam_credential(
                client, team_id, owner_cookie, ["tasks:read"]
            )
            iam_read = await client.get(
                f"/p/{instance_id}/api/sessions", headers=bearer_headers(read_token)
            )
            assert iam_read.status == 200

            _limited_account_id, _limited_id, limited_token = await _iam_credential(
                client, team_id, owner_cookie, ["config:read"]
            )
            forbidden_read = await client.get(
                f"/p/{instance_id}/api/sessions", headers=bearer_headers(limited_token)
            )
            assert forbidden_read.status == 403

            iam_write = await client.post(
                f"/p/{instance_id}/api/opened-sessions",
                json={"session_id": "reader-cannot-write"},
                headers=bearer_headers(read_token),
            )
            assert iam_write.status == 403
            assert (await iam_write.json())["error"]["code"] == "team_proxy_read_only"
            assert ("POST", "/api/opened-sessions") not in requests

            http_account_id, http_credential_id, http_token = await _iam_credential(
                client, team_id, owner_cookie, ["tasks:read"]
            )
            slow_response = await client.get(
                f"/p/{instance_id}/api/slow", headers=bearer_headers(http_token)
            )
            await asyncio.wait_for(slow_started.wait(), timeout=1)
            assert await slow_response.content.readexactly(5) == b"first"
            revoked_http = await client.delete(
                f"{PREFIX}/teams/{team_id}/iam-accounts/{http_account_id}"
                f"/credentials/{http_credential_id}",
                headers=cookie_origin_headers(owner_cookie),
            )
            assert revoked_http.status == 204
            try:
                remainder = await asyncio.wait_for(slow_response.content.read(), timeout=3)
            except (ClientError, asyncio.IncompleteReadError):
                remainder = b""
            assert remainder == b""
            slow_release.set()

            account_id, credential_id, stream_token = await _iam_credential(
                client, team_id, owner_cookie, ["tasks:read"]
            )
            socket = await client.ws_connect(
                f"/p/{instance_id}/ws/client", headers=bearer_headers(stream_token)
            )
            assert (await socket.receive_str()) == "event-auth"
            revoked = await client.delete(
                f"{PREFIX}/teams/{team_id}/iam-accounts/{account_id}/credentials/{credential_id}",
                headers=cookie_origin_headers(owner_cookie),
            )
            assert revoked.status == 204
            message = await asyncio.wait_for(socket.receive(), timeout=3)
            assert message.type in {web.WSMsgType.CLOSE, web.WSMsgType.CLOSED}
            assert socket.close_code == 1008
    finally:
        slow_release.set()
        await upstream.close()
