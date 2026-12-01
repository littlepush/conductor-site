"""Proxied HTTP tests (design doc §4, §7.2, §10 D): account isolation, path
restrictions, forged header stripping, conditional requests, Range and
streaming, large uploads, the busy limit, per-stage timeouts, Location
rewrite and disconnect handling.
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from typing import Any

import aiohttp
import aiohttp.web
import pytest
from aiohttp.test_utils import TestClient
from yarl import URL

from conductor_service.proxy.tunnel import KEY_TUNNELS
from helpers import PUBLIC_URL, bearer_headers, cookie_headers, create_client_token, register_user
from proxy_fakes import ProxyEnv

pytestmark = pytest.mark.asyncio


@pytest.fixture
def stage_timeouts(monkeypatch: pytest.MonkeyPatch) -> float:
    """Shrink the stage idle timeouts to a testable value; returns the patched value."""
    value = 0.5
    monkeypatch.setattr("conductor_service.proxy.tunnel.STAGE_TIMEOUT_SECONDS", value)
    return value


def _origin_headers(cookie: str) -> dict[str, str]:
    return {"Cookie": f"conductor_session={cookie}", "Origin": PUBLIC_URL}


async def test_proxy_requires_authentication(client: TestClient) -> None:
    """No cookie and no bearer token answers 401 (design doc §4)."""
    response = await client.get("/p/00000000-0000-0000-0000-000000000000/api/sessions")
    assert response.status == 401
    body = await response.json()
    assert body["error"]["code"] == "unauthorized"


async def test_other_account_service_is_invisible(client: TestClient) -> None:
    """Another account's service id is indistinguishable from an unknown one (404)."""
    first = await ProxyEnv.create(client)
    try:
        _status, _body, other_cookie = await register_user(client, email="other@example.com")
        headers = cookie_headers(other_cookie or "")
        response = await client.get(first.url("/api/sessions"), headers=headers)
        assert response.status == 404
        assert (await response.json())["error"]["code"] == "not_found"
        # A PAT is never accepted by the proxy.
        _status2, _body2, token = await _app_token(client)
        response = await client.get(first.url("/api/sessions"), headers=bearer_headers(token))
        assert response.status == 401
        assert response.headers["WWW-Authenticate"] == 'Bearer realm="conductor-proxy"'
        # The other account cannot issue a client token for this service.
        issue_status, _issue_body = await create_client_token(client, token, first.service_id)
        assert issue_status == 404
    finally:
        await first.aclose()


async def _app_token(client: TestClient) -> tuple[int, dict, str]:
    response = await client.post(
        "/api/conductor/app-tokens",
        json={"email": "other@example.com", "password": "correct-horse-battery"},
    )
    body = await response.json()
    return response.status, body, body["token"]


async def test_unknown_service_answers_404(client: TestClient) -> None:
    cookie = (await register_user(client))[2]
    response = await client.get(
        "/p/00000000-0000-0000-0000-000000000000/api/x", headers=cookie_headers(cookie or "")
    )
    assert response.status == 404


async def test_internal_paths_are_refused(client: TestClient) -> None:
    """The internal execution API and the podium-local management API are never proxied."""
    env = await ProxyEnv.create(client)
    try:
        for tail in ("/api/internal/execute", "/api/internal/", "/api/conductor/account"):
            response = await client.get(env.url(tail), headers=env.cookie_headers())
            assert response.status == 403, tail
            assert (await response.json())["error"]["code"] == "forbidden"
        # POST with the right origin is refused just the same.
        response = await client.post(
            env.url("/api/internal/execute"), headers=_origin_headers(env.cookie), json={}
        )
        assert response.status == 403
    finally:
        await env.aclose()


async def test_disallowed_paths_under_the_service_prefix(client: TestClient) -> None:
    env = await ProxyEnv.create(client)
    try:
        # Other /ws/* paths are refused explicitly (§4).
        response = await client.get(env.url("/ws/baton"), headers=env.cookie_headers())
        assert response.status == 403
        response = await client.get(env.url("/ws/anything"), headers=env.cookie_headers())
        assert response.status == 403
        # Everything else 404s. /web without a trailing slash is not in this
        # list: it redirects to /p/{id}/web/ so the musical build's relative
        # asset URLs keep resolving inside the service prefix (task E).
        for tail in ("/", "/other", "/api"):
            response = await client.get(env.url(tail), headers=env.cookie_headers())
            assert response.status == 404, tail
    finally:
        await env.aclose()


async def test_service_root_redirects_to_web(client: TestClient) -> None:
    env = await ProxyEnv.create(client)
    try:
        response = await client.get(
            f"/p/{env.service_id}", headers=env.cookie_headers(), allow_redirects=False
        )
        assert response.status == 302
        assert response.headers["Location"] == f"/p/{env.service_id}/web/"
    finally:
        await env.aclose()


async def test_service_web_without_trailing_slash_redirects(client: TestClient) -> None:
    """/p/{id}/web joins the documented entry: relative assets need the slash form (task E)."""
    env = await ProxyEnv.create(client)
    try:
        response = await client.get(
            f"/p/{env.service_id}/web", headers=env.cookie_headers(), allow_redirects=False
        )
        assert response.status == 302
        assert response.headers["Location"] == f"/p/{env.service_id}/web/"
    finally:
        await env.aclose()


async def test_service_root_applies_the_same_service_rules(client: TestClient) -> None:
    """The /p/{id} entry point answers 401/404 like the proxied routes (§4)."""
    env = await ProxyEnv.create(client)
    try:
        # No credentials at all: 401.
        response = await client.get(f"/p/{env.service_id}", allow_redirects=False)
        assert response.status == 401
        # An unknown id is indistinguishable from a foreign one: 404.
        response = await client.get(
            "/p/00000000-0000-0000-0000-000000000000",
            headers=cookie_headers(env.cookie),
            allow_redirects=False,
        )
        assert response.status == 404
        # Another account's service: 404 as well.
        _status, _body, other_cookie = await register_user(client, email="other@example.com")
        response = await client.get(
            f"/p/{env.service_id}",
            headers=cookie_headers(other_cookie or ""),
            allow_redirects=False,
        )
        assert response.status == 404
    finally:
        await env.aclose()


async def test_malformed_paths_answer_400(client: TestClient) -> None:
    """Encoded slash, backslash, empty and dot segments answer 400 (§4)."""
    env = await ProxyEnv.create(client)
    try:
        for raw in (
            f"/p/{env.service_id}/api/a%2Fb",
            f"/p/{env.service_id}/api/a%5Cb",
            f"/p/{env.service_id}/api/a//b",
        ):
            response = await client.get(URL(raw, encoded=True), headers=env.cookie_headers())
            assert response.status == 400, raw
            assert (await response.json())["error"]["code"] == "bad_request"
    finally:
        await env.aclose()


async def test_forged_request_headers_are_stripped(client: TestClient) -> None:
    """Only the whitelisted request headers reach the local podium (§7.2)."""
    env = await ProxyEnv.create(client)
    try:
        issue_status, issue_body = await create_client_token(client, env.pat, env.service_id)
        assert issue_status == 201
        headers = env.cookie_headers()
        headers.update(
            {
                "Accept": "application/json",
                "Accept-Language": "en",
                "X-Forwarded-For": "203.0.113.9",
                "Forwarded": "for=203.0.113.9",
                "Host": "evil.example",
                "Authorization": f"Bearer {issue_body['client_token']}",
                "Cookie": f"conductor_session={env.cookie}; local-cookie=yes",
                "X-Podium-Cache": "spoiled",
            }
        )
        response = await client.get(env.url("/api/echo"), headers=headers)
        assert response.status == 200
        recorded = env.podium.requests[-1]
        sent = recorded["headers"]
        assert sent.get("Accept") == ["application/json"]
        assert sent.get("Accept-Language") == ["en"]
        for forged in ("X-Forwarded-For", "Forwarded", "Authorization", "X-Podium-Cache"):
            assert forged not in sent, forged
        # The Host header is not taken from the client either: the connector
        # dials the fixed local address, so the podium sees its own host.
        assert sent.get("Host") == [f"127.0.0.1:{env.podium.port}"]
        # The conductor's session cookie never travels to the podium.
        cookie_values = sent.get("Cookie", [])
        assert all("conductor_session" not in value for value in cookie_values)
    finally:
        await env.aclose()


async def test_state_changing_proxy_needs_site_origin(client: TestClient) -> None:
    """Cookie-carried POST/PUT/DELETE through the proxy require the site Origin (§4)."""
    env = await ProxyEnv.create(client)
    try:
        response = await client.post(env.url("/api/echo"), headers=env.cookie_headers(), json={})
        assert response.status == 403
        response = await client.post(
            env.url("/api/echo"), headers=_origin_headers(env.cookie), json={}
        )
        assert response.status == 200
        # A client-token request has no cookie, so it needs no Origin.
        _status, _body, token = await _own_client_token(client, env.service_id)
        response = await client.post(env.url("/api/echo"), headers=bearer_headers(token), json={})
        assert response.status == 200
    finally:
        await env.aclose()


async def _own_client_token(client: TestClient, service_id: str) -> tuple[int, dict, str]:
    response = await client.post(
        "/api/conductor/app-tokens",
        json={"email": "user@example.com", "password": "correct-horse-battery"},
    )
    body = await response.json()
    assert response.status == 201, body
    issue_status, issue_body = await create_client_token(client, body["token"], service_id)
    assert issue_status == 201, issue_body
    return issue_status, issue_body, issue_body["client_token"]


async def test_response_headers_are_filtered(client: TestClient) -> None:
    """Only whitelisted response headers reach the client; X-Podium-Cache passes (§7.2)."""
    env = await ProxyEnv.create(client)
    try:
        env.podium.set_response(
            "/web/app.js",
            200,
            {
                "Content-Type": "text/javascript",
                "ETag": '"abc123"',
                "Cache-Control": "max-age=60",
                "X-Podium-Cache": "HIT",
                "Set-Cookie": "local=yes",
                "Access-Control-Allow-Origin": "*",
            },
            b"console.log(1)",
        )
        response = await client.get(env.url("/web/app.js"), headers=env.cookie_headers())
        assert response.status == 200
        assert response.headers["X-Podium-Cache"] == "HIT"
        assert response.headers["ETag"] == '"abc123"'
        for dropped in ("Set-Cookie", "Access-Control-Allow-Origin"):
            assert dropped not in response.headers, dropped
    finally:
        await env.aclose()


async def test_conditional_request_round_trip(client: TestClient) -> None:
    """If-None-Match travels upstream and the 304 comes back without a body (§10 D)."""
    env = await ProxyEnv.create(client)
    try:
        env.podium.set_response("/web/app.js", 304, {"ETag": '"abc123"'}, b"")
        headers = env.cookie_headers()
        headers["If-None-Match"] = '"abc123"'
        response = await client.get(env.url("/web/app.js"), headers=headers)
        assert response.status == 304
        assert await response.read() == b""
        assert response.headers["ETag"] == '"abc123"'
        recorded = env.podium.requests[-1]
        assert recorded["headers"].get("If-None-Match") == ['"abc123"']
    finally:
        await env.aclose()


async def test_range_request_round_trip(client: TestClient) -> None:
    """Range in, 206 with Content-Range and the partial body out (§7.2)."""
    env = await ProxyEnv.create(client)
    try:
        payload = bytes(range(256)) * 40  # 10240 bytes
        env.podium.set_response(
            "/web/blob.bin",
            206,
            {
                "Content-Type": "application/octet-stream",
                "Content-Range": f"bytes 100-1099/{len(payload)}",
                "Accept-Ranges": "bytes",
            },
            payload[100:1100],
        )
        headers = env.cookie_headers()
        headers["Range"] = "bytes=100-1099"
        response = await client.get(env.url("/web/blob.bin"), headers=headers)
        assert response.status == 206
        assert response.headers["Content-Range"] == f"bytes 100-1099/{len(payload)}"
        assert await response.read() == payload[100:1100]
        assert env.podium.requests[-1]["headers"].get("Range") == ["bytes=100-1099"]
    finally:
        await env.aclose()


async def test_upload_is_chunked_and_complete(client: TestClient) -> None:
    """A 3 MiB upload arrives complete and without a Content-Length upstream (§7.2)."""
    env = await ProxyEnv.create(client)
    try:
        payload = bytes((i % 251) for i in range(3 * 1024 * 1024))  # exactly 3 MiB
        digest_holder: dict[str, str] = {}

        async def upload(request: aiohttp.web.Request) -> aiohttp.web.Response:
            digest = hashlib.sha256()
            size = 0
            while True:
                chunk = await request.content.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
                size += len(chunk)
            digest_holder["digest"] = digest.hexdigest()
            digest_holder["size"] = str(size)
            digest_holder["content_length"] = request.headers.get("Content-Length", "")
            return aiohttp.web.json_response({"size": size})

        env.podium.register_handler("/api/upload", upload)
        response = await client.post(
            env.url("/api/upload"), headers=_origin_headers(env.cookie), data=payload
        )
        assert response.status == 200
        assert digest_holder["size"] == str(len(payload))
        assert digest_holder["digest"] == hashlib.sha256(payload).hexdigest()
        # The body is always forwarded chunked: no content length upstream.
        assert digest_holder["content_length"] == ""
    finally:
        await env.aclose()


async def test_fifty_mib_upload_through_the_proxy(client: TestClient) -> None:
    """The design's 50 MiB upload passes end to end (§7.2, §10 D)."""
    env = await ProxyEnv.create(client)
    try:
        chunk = bytes((i % 251) for i in range(1024 * 1024))
        digest = hashlib.sha256()

        async def upload(request: aiohttp.web.Request) -> aiohttp.web.Response:
            server_digest = hashlib.sha256()
            received = 0
            while True:
                part = await request.content.read(1024 * 1024)
                if not part:
                    break
                server_digest.update(part)
                received += len(part)
            return aiohttp.web.json_response(
                {"digest": server_digest.hexdigest(), "size": received}
            )

        env.podium.register_handler("/api/upload", upload)

        async def body() -> Any:
            for _ in range(50):
                yield chunk

        response = await client.post(
            env.url("/api/upload"),
            headers=_origin_headers(env.cookie),
            data=body(),
        )
        assert response.status == 200
        result = await response.json()
        assert result["size"] == 50 * 1024 * 1024
        for _ in range(50):
            digest.update(chunk)
        assert result["digest"] == digest.hexdigest()
    finally:
        await env.aclose()


async def test_busy_limit_at_128_in_flight(client: TestClient) -> None:
    """The 129th concurrent request answers 503 busy (§7.2)."""
    env = await ProxyEnv.create(client, with_bridge=False)
    session = aiohttp.ClientSession(
        base_url=str(client.server.make_url("")), connector=aiohttp.TCPConnector(limit=200)
    )
    try:
        headers = {"Cookie": f"conductor_session={env.cookie}"}
        url = env.url("/api/slow")
        pending = [asyncio.create_task(session.get(url, headers=headers)) for _ in range(128)]
        # The busy limit engages only once the server has registered all 128
        # flows; a fixed sleep races that registration on a slow runner.
        # Poll the live tunnel session until every flow is counted.
        tunnel_session = client.server.app[KEY_TUNNELS][env.service_id]
        deadline = time.monotonic() + 10.0
        while tunnel_session.in_flight < 128:
            if time.monotonic() > deadline:
                pytest.fail("the 128 requests did not register as in flight in time")
            await asyncio.sleep(0.02)
        extra = await session.get(url, headers=headers)
        assert extra.status == 503
        assert (await extra.json())["error"]["code"] == "busy"
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    finally:
        await session.close()
        await env.aclose()


async def test_response_start_timeout_answers_504(
    client: TestClient, stage_timeouts: float
) -> None:
    """No response_start after request_end: 504 upstream_timeout and a cancel (§7.2)."""
    env = await ProxyEnv.create(client, with_bridge=False)
    try:
        response = await client.get(env.url("/api/sessions"), headers=env.cookie_headers())
        assert response.status == 504
        assert (await response.json())["error"]["code"] == "upstream_timeout"
        header, _data = await env.tunnel.receive_until("cancel", timeout=5)
        assert header["reason"] == "upstream_timeout"
    finally:
        await env.aclose()


async def test_request_body_stall_timeout_answers_504(
    client: TestClient, stage_timeouts: float
) -> None:
    """A stalled upload cancels the request and answers 504 (§7.2)."""
    env = await ProxyEnv.create(client, with_bridge=False)
    session = aiohttp.ClientSession(base_url=str(client.server.make_url("")))
    try:

        async def stalled_body() -> Any:
            yield b"first-chunk"
            await asyncio.sleep(10)

        headers = {"Cookie": f"conductor_session={env.cookie}", "Origin": PUBLIC_URL}
        response = await session.post(env.url("/api/upload"), headers=headers, data=stalled_body())
        assert response.status == 504
        header, _data = await env.tunnel.receive_until("cancel", timeout=5)
        assert header["reason"] == "upstream_timeout"
    finally:
        await session.close()
        await env.aclose()


async def test_response_body_stall_cuts_the_stream(
    client: TestClient, stage_timeouts: float
) -> None:
    """A response that stalls mid-body is aborted upstream and cut client-side (§7.2)."""
    env = await ProxyEnv.create(client, with_bridge=False)
    session = aiohttp.ClientSession(base_url=str(client.server.make_url("")))
    try:
        headers = {"Cookie": f"conductor_session={env.cookie}"}

        async def responder() -> None:
            header, _data = await env.tunnel.receive_until("request_start")
            rid = header["id"]
            await env.tunnel.send_frame(
                {
                    "v": 1,
                    "id": rid,
                    "type": "response_start",
                    "status": 200,
                    "headers": {"Content-Type": "application/octet-stream"},
                }
            )
            await env.tunnel.send_frame({"v": 1, "id": rid, "type": "response_data"}, b"partial")

        pump = asyncio.create_task(responder())
        response = await session.get(env.url("/api/x"), headers=headers)
        assert response.status == 200
        with pytest.raises(
            (aiohttp.ClientPayloadError, aiohttp.ServerDisconnectedError, ConnectionError)
        ):
            await response.read()
        header, _data = await env.tunnel.receive_until("cancel", timeout=5)
        assert header["reason"] == "upstream_timeout"
        pump.cancel()
        await asyncio.gather(pump, return_exceptions=True)
    finally:
        await session.close()
        await env.aclose()


async def test_client_disconnect_sends_cancel(client: TestClient) -> None:
    """A client that drops mid-upload produces cancel(client_disconnected) (§7.2)."""
    env = await ProxyEnv.create(client)
    try:

        async def slow_accept(request: aiohttp.web.Request) -> aiohttp.web.Response:
            while True:
                chunk = await request.content.read(1024)
                if not chunk:
                    break
            return aiohttp.web.json_response({})

        env.podium.register_handler("/api/upload", slow_accept)
        session = aiohttp.ClientSession(base_url=str(client.server.make_url("")))

        async def stalled_body() -> Any:
            yield b"some-bytes"
            await asyncio.sleep(30)

        task = asyncio.create_task(
            session.post(
                env.url("/api/upload"), headers=_origin_headers(env.cookie), data=stalled_body()
            )
        )
        await asyncio.sleep(0.3)  # the first chunk is through, the rest never comes
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        # The bridge records the cancel it receives (its own receiver owns
        # the tunnel socket, so the test must not read frames directly).
        for _ in range(100):
            if "client_disconnected" in env.bridge.cancels:
                break
            await asyncio.sleep(0.02)
        assert "client_disconnected" in env.bridge.cancels
        await session.close()
    finally:
        await env.aclose()


async def test_tunnel_death_mid_request_answers_503(client: TestClient) -> None:
    """If the podium tunnel dies before the response, the client gets 503 (§7.2)."""
    env = await ProxyEnv.create(client, with_bridge=False)
    try:

        async def killer() -> None:
            header, _data = await env.tunnel.receive_until("request_start")
            await env.tunnel.close()

        pump = asyncio.create_task(killer())
        response = await client.get(env.url("/api/sessions"), headers=env.cookie_headers())
        assert response.status == 503
        assert (await response.json())["error"]["code"] == "service_offline"
        await pump
    finally:
        await env.aclose()


async def test_location_rewrite_prefixed_relative_and_absolute(client: TestClient) -> None:
    """Location targets resolve and carry the /p/{id} prefix (§7.2)."""
    env = await ProxyEnv.create(client)
    try:
        cases = {
            "/api/other": f"/p/{env.service_id}/api/other",  # local-absolute path
            "other": f"/p/{env.service_id}/api/other",  # relative reference
            "/web/": f"/p/{env.service_id}/web/",
        }
        for upstream, expected in cases.items():
            env.podium.set_response("/api/redirect", 302, {"Location": upstream}, b"")
            response = await client.get(
                env.url("/api/redirect"), headers=env.cookie_headers(), allow_redirects=False
            )
            assert response.status == 302, upstream
            assert response.headers["Location"] == expected, upstream
    finally:
        await env.aclose()


async def test_location_rewrite_is_case_insensitive(client: TestClient) -> None:
    """A lowercase `location` header follows the same rewrite rules (§7.2)."""
    env = await ProxyEnv.create(client)
    try:
        env.podium.set_response("/api/redirect", 302, {"location": "/api/other"}, b"")
        response = await client.get(
            env.url("/api/redirect"), headers=env.cookie_headers(), allow_redirects=False
        )
        assert response.status == 302
        assert response.headers["Location"] == f"/p/{env.service_id}/api/other"

        env.podium.set_response("/api/redirect", 302, {"location": "https://evil.example/x"}, b"")
        response = await client.get(
            env.url("/api/redirect"), headers=env.cookie_headers(), allow_redirects=False
        )
        assert response.status == 502
        assert (await response.json())["error"]["code"] == "upstream_error"
    finally:
        await env.aclose()


async def test_location_to_foreign_host_is_refused(client: TestClient) -> None:
    """An absolute Location that survived the connector points elsewhere: 502 (§7.2)."""
    env = await ProxyEnv.create(client)
    try:
        for upstream in ("https://evil.example/x", "http://127.0.0.1:9/api/x", "/ws/client"):
            env.podium.set_response("/api/redirect", 302, {"Location": upstream}, b"")
            response = await client.get(
                env.url("/api/redirect"), headers=env.cookie_headers(), allow_redirects=False
            )
            assert response.status == 502, upstream
            assert (await response.json())["error"]["code"] == "upstream_error", upstream
    finally:
        await env.aclose()


async def test_head_response_consumes_the_end_and_keeps_the_tunnel_usable(
    client: TestClient,
) -> None:
    """A HEAD answer waits for the podium's response_end; the tunnel survives (§7.2)."""
    env = await ProxyEnv.create(client)
    try:
        response = await client.head(env.url("/api/echo"), headers=env.cookie_headers())
        assert response.status == 200
        assert await response.read() == b""
        # The tunnel must still work after the HEAD exchange.
        followup = await client.get(env.url("/api/echo"), headers=env.cookie_headers())
        assert followup.status == 200
    finally:
        await env.aclose()


async def test_empty_body_status_consumes_the_end_and_keeps_the_tunnel_usable(
    client: TestClient,
) -> None:
    """A 304 round trip consumes the podium's response_end cleanly (§7.2)."""
    env = await ProxyEnv.create(client)
    try:
        env.podium.set_response("/web/app.js", 304, {"ETag": '"same"'}, b"")
        headers = env.cookie_headers()
        headers["If-None-Match"] = '"same"'
        response = await client.get(env.url("/web/app.js"), headers=headers)
        assert response.status == 304
        followup = await client.get(env.url("/api/echo"), headers=env.cookie_headers())
        assert followup.status == 200
    finally:
        await env.aclose()


async def test_error_frame_maps_to_status_codes(client: TestClient) -> None:
    """Podium error frames map to the §7.2 status table with the frame code."""
    env = await ProxyEnv.create(client, with_bridge=False)
    try:
        codes = {
            "busy": 503,
            "upstream_timeout": 504,
            "upstream_error": 502,
            "protocol_error": 502,
            "service_offline": 503,
        }
        for frame_code, expected_status in codes.items():

            async def responder(frame_code: str = frame_code) -> None:
                header, _data = await env.tunnel.receive_until("request_start")
                await env.tunnel.send_frame(
                    {
                        "v": 1,
                        "id": header["id"],
                        "type": "error",
                        "code": frame_code,
                        "message": "the local request failed",
                    }
                )

            pump = asyncio.create_task(responder())
            response = await client.get(env.url("/api/x"), headers=env.cookie_headers())
            assert response.status == expected_status, frame_code
            body = await response.json()
            assert body["error"]["code"] == frame_code, frame_code
            assert body["error"]["message"] == "the local request failed"
            await pump
    finally:
        await env.aclose()


async def test_early_response_stops_the_upload(client: TestClient, stage_timeouts: float) -> None:
    """A response that arrives before the body finished still completes (§7.2 corner)."""
    env = await ProxyEnv.create(client, with_bridge=False)
    session = aiohttp.ClientSession(base_url=str(client.server.make_url("")))
    try:

        async def slow_body() -> Any:
            yield b"first"
            await asyncio.sleep(10)

        headers = {"Cookie": f"conductor_session={env.cookie}", "Origin": PUBLIC_URL}

        async def early_responder() -> None:
            header, _data = await env.tunnel.receive_until("request_start")
            rid = header["id"]
            await env.tunnel.send_frame(
                {"v": 1, "id": rid, "type": "response_start", "status": 413, "headers": {}}
            )
            await env.tunnel.send_frame({"v": 1, "id": rid, "type": "response_end"})

        pump = asyncio.create_task(early_responder())
        response = await session.post(env.url("/api/upload"), headers=headers, data=slow_body())
        assert response.status == 413
        pump.cancel()
        await asyncio.gather(pump, return_exceptions=True)
    finally:
        await session.close()
        await env.aclose()


async def test_repeated_request_headers_keep_their_order(client: TestClient) -> None:
    """Multi-valued whitelisted headers survive as an ordered list (§7.2)."""
    env = await ProxyEnv.create(client)
    try:
        session = aiohttp.ClientSession(base_url=str(client.server.make_url("")))
        headers = [
            ("Cookie", f"conductor_session={env.cookie}"),
            ("Accept", "text/html"),
            ("Accept", "application/json"),
        ]
        response = await session.get(env.url("/api/echo"), headers=headers)
        assert response.status == 200
        recorded = env.podium.requests[-1]["headers"]
        assert recorded.get("Accept") == ["text/html", "application/json"]
        await session.close()
    finally:
        await env.aclose()


async def test_token_query_parameter_is_stripped(client: TestClient) -> None:
    """`token` parameters never travel to the local podium (§7.2)."""
    env = await ProxyEnv.create(client)
    try:
        response = await client.get(
            env.url("/api/echo") + "?token=remote-secret&keep=1", headers=env.cookie_headers()
        )
        assert response.status == 200
        assert env.podium.requests[-1]["query"] == "keep=1"
    finally:
        await env.aclose()


async def test_query_string_with_path_like_values_is_forwarded(client: TestClient) -> None:
    """§4 restricts path segments; query values keep their raw spelling (§7.2)."""
    env = await ProxyEnv.create(client)
    try:
        response = await client.get(
            env.url("/api/echo") + "?redirect=//evil.example&u=%2Fb&q=a%5Cb",
            headers=env.cookie_headers(),
        )
        assert response.status == 200
        recorded = env.podium.requests[-1]["query"]
        # The local stack decodes percent-escapes; what matters is that the
        # query travelled intact in order instead of answering 400.
        assert "redirect=//evil.example" in recorded
        assert recorded.endswith("u=/b&q=a\\b")
    finally:
        await env.aclose()


async def test_stalled_download_does_not_block_other_requests(client: TestClient) -> None:
    """A stalled download is cut at the pending bound; others keep moving (§7.2).

    The slow client stays connected but never reads: once its flow reaches
    the 8 MiB pending bound the flow is abandoned (its response is cut, the
    podium told to stop) and a request on the same tunnel still completes.
    """
    env = await ProxyEnv.create(client)
    try:

        async def endless(request: aiohttp.web.Request) -> aiohttp.web.StreamResponse:
            response = aiohttp.web.StreamResponse(status=200)
            await response.prepare(request)
            chunk = bytes((i % 251) for i in range(1024 * 1024))
            for _ in range(64):  # 64 MiB; the client never reads it all
                await response.write(chunk)
            await response.write_eof()
            return response

        env.podium.register_handler("/api/big", endless)
        session = aiohttp.ClientSession(base_url=str(client.server.make_url("")))
        slow = await session.get(env.url("/api/big"), headers=env.cookie_headers())
        assert slow.status == 200
        await asyncio.sleep(1.5)  # let the flow reach the pending bound

        # Another request on the same tunnel must not wait for the stalled one.
        fast = await asyncio.wait_for(
            session.get(env.url("/api/echo"), headers=env.cookie_headers()), 5
        )
        assert fast.status == 200

        # The abandoned download is cut client-side.
        with pytest.raises(
            (aiohttp.ClientPayloadError, aiohttp.ServerDisconnectedError, ConnectionError)
        ):
            await slow.read()
        await session.close()
    finally:
        await env.aclose()


async def test_download_over_the_pending_bound_streams_completely(
    client: TestClient,
) -> None:
    """The 8 MiB bound limits queued data, not the total body size (§7.2).

    A client that keeps reading drains the pending queue as the consumer
    writes, so a download larger than the bound streams through byte-exact.
    """
    env = await ProxyEnv.create(client)
    try:
        total = 12 * 1024 * 1024  # over the 8 MiB pending bound
        chunk = bytes((i % 251) for i in range(256 * 1024))

        async def big(request: aiohttp.web.Request) -> aiohttp.web.StreamResponse:
            response = aiohttp.web.StreamResponse(status=200)
            await response.prepare(request)
            for _ in range(total // len(chunk)):
                await response.write(chunk)
            await response.write_eof()
            return response

        env.podium.register_handler("/api/big", big)
        session = aiohttp.ClientSession(base_url=str(client.server.make_url("")))
        response = await asyncio.wait_for(
            session.get(env.url("/api/big"), headers=env.cookie_headers()), 30
        )
        assert response.status == 200
        digest = hashlib.sha256()
        received = 0
        while True:
            part = await response.content.read(256 * 1024)
            if not part:
                break
            digest.update(part)
            received += len(part)
        assert received == total
        expected = hashlib.sha256()
        for _ in range(total // len(chunk)):
            expected.update(chunk)
        assert digest.hexdigest() == expected.hexdigest()
        await session.close()
    finally:
        await env.aclose()


async def test_location_header_array_is_rewritten(client: TestClient) -> None:
    """Repeated Location headers (§7.2 string arrays) rewrite every element."""
    env = await ProxyEnv.create(client, with_bridge=False)
    try:
        headers = env.cookie_headers()

        async def responder(list_value: list[str]) -> None:
            header, _data = await env.tunnel.receive_until("request_start")
            await env.tunnel.send_frame(
                {
                    "v": 1,
                    "id": header["id"],
                    "type": "response_start",
                    "status": 302,
                    "headers": {"Location": list_value},
                }
            )
            await env.tunnel.send_frame({"v": 1, "id": header["id"], "type": "response_end"})

        pump = asyncio.create_task(responder(["/api/other", "/web/"]))
        response = await client.get(
            env.url("/api/redirect"), headers=headers, allow_redirects=False
        )
        await pump
        assert response.status == 302
        assert response.headers.getall("Location") == [
            f"/p/{env.service_id}/api/other",
            f"/p/{env.service_id}/web/",
        ]
    finally:
        await env.aclose()


async def test_location_header_array_with_foreign_host_is_refused(client: TestClient) -> None:
    """One foreign element in a Location array answers 502 (§7.2)."""
    env = await ProxyEnv.create(client, with_bridge=False)
    try:
        headers = env.cookie_headers()

        async def responder() -> None:
            header, _data = await env.tunnel.receive_until("request_start")
            await env.tunnel.send_frame(
                {
                    "v": 1,
                    "id": header["id"],
                    "type": "response_start",
                    "status": 302,
                    "headers": {"Location": ["/api/ok", "https://evil.example/x"]},
                }
            )
            await env.tunnel.send_frame({"v": 1, "id": header["id"], "type": "response_end"})

        pump = asyncio.create_task(responder())
        response = await client.get(
            env.url("/api/redirect"), headers=headers, allow_redirects=False
        )
        await pump
        assert response.status == 502
        assert (await response.json())["error"]["code"] == "upstream_error"
    finally:
        await env.aclose()


async def test_two_requests_interleave_over_one_tunnel(client: TestClient) -> None:
    """Different request ids interleave; each response stays intact (§7.2)."""
    env = await ProxyEnv.create(client)
    try:
        env.podium.set_response("/api/a", 200, {"Content-Type": "application/json"}, b'{"who":"a"}')
        env.podium.set_response("/api/b", 200, {"Content-Type": "application/json"}, b'{"who":"b"}')
        responses = await asyncio.gather(
            client.get(env.url("/api/a"), headers=env.cookie_headers()),
            client.get(env.url("/api/b"), headers=env.cookie_headers()),
        )
        assert responses[0].status == 200 and responses[1].status == 200
        assert await responses[0].json() == {"who": "a"}
        assert await responses[1].json() == {"who": "b"}
    finally:
        await env.aclose()
