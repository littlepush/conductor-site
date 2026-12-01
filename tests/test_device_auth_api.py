"""Device authorization API tests (design doc §4, §5, §6): code pair creation, the
confirmation-page info read, approval state transitions, one-time polling with
personal access token creation, and the codes' 5-minute expiry.
"""

from __future__ import annotations

import asyncio
import re

import pytest
from aiohttp.test_utils import TestClient

from conductor_service.keys import KEY_DB
from conductor_service.security import sha256_digest
from helpers import (
    PUBLIC_URL,
    TIMESTAMP_RE,
    approve_device,
    bearer_headers,
    cookie_headers,
    cookie_origin_headers,
    poll_device,
    register_user,
    start_device_authorization,
)


@pytest.mark.asyncio
async def test_create_device_code_returns_contract_fields(client: TestClient) -> None:
    """201 carries device_code, an 8-character user_code, the activate URL, expiry and interval."""
    response = await client.post(
        "/api/conductor/device-codes", json={"device_name": "Study MacBook"}
    )
    assert response.status == 201
    assert response.headers["Cache-Control"] == "no-store"
    body = await response.json()
    assert body["device_code"]
    assert re.match(r"^[A-Z2-9]{8}$", body["user_code"])
    assert body["verification_url"] == f"{PUBLIC_URL}/activate?code={body['user_code']}"
    assert re.match(TIMESTAMP_RE, body["expires_at"])
    assert body["interval_seconds"] == 3


@pytest.mark.asyncio
async def test_create_device_code_rejects_bad_names(client: TestClient) -> None:
    """Empty, over-long and non-string device names answer 400; unlisted fields too."""
    for payload in [
        {"device_name": ""},
        {"device_name": "x" * 81},
        {"device_name": 42},
        {},
        {"device_name": "ok", "extra": 1},
    ]:
        response = await client.post("/api/conductor/device-codes", json=payload)
        assert response.status == 400, payload
        assert (await response.json())["error"]["code"] == "bad_request"


@pytest.mark.asyncio
async def test_info_read_requires_cookie_and_returns_device_name(client: TestClient) -> None:
    """The confirmation-page read answers 401 without a session and 404 for unknown codes."""
    cookie = (await register_user(client))[2]
    _, created = await start_device_authorization(client)
    no_cookie = await client.get(f"/api/conductor/device-codes/{created['user_code']}")
    assert no_cookie.status == 401
    info = await client.get(
        f"/api/conductor/device-codes/{created['user_code']}",
        headers=cookie_headers(cookie),
    )
    assert info.status == 200
    body = await info.json()
    assert body["device_name"] == "Study MacBook"
    assert re.match(TIMESTAMP_RE, body["expires_at"])
    unknown = await client.get(
        "/api/conductor/device-codes/ZZZZZZZZ", headers=cookie_headers(cookie)
    )
    assert unknown.status == 404


@pytest.mark.asyncio
async def test_approve_transitions_and_errors(client: TestClient) -> None:
    """Approve moves pending -> approved (204); reuse answers 409; unknown answers 400."""
    cookie = (await register_user(client))[2]
    _, created = await start_device_authorization(client)
    no_cookie = await client.post(
        "/api/conductor/device-codes/approve", json={"user_code": created["user_code"]}
    )
    assert no_cookie.status == 401
    status, _ = await approve_device(client, cookie, created["user_code"])
    assert status == 204
    again, body = await approve_device(client, cookie, created["user_code"])
    assert again == 409
    assert body["error"]["code"] == "conflict"
    unknown, _ = await approve_device(client, cookie, "ZZZZZZZZ")
    assert unknown == 400
    missing = await client.post(
        "/api/conductor/device-codes/approve",
        json={},
        headers=cookie_origin_headers(cookie),
    )
    assert missing.status == 400


@pytest.mark.asyncio
async def test_poll_returns_pending_then_one_time_approved(client: TestClient) -> None:
    """Podium sees pending, then one approved payload containing only its account token."""
    cookie = (await register_user(client))[2]
    _, created = await start_device_authorization(client, device_name="Studio iMac")
    pending_status, pending = await poll_device(client, created["device_code"])
    assert pending_status == 200
    assert pending == {"status": "pending"}

    status, _ = await approve_device(client, cookie, created["user_code"])
    assert status == 204
    # The poll window allows one request per code per 3 seconds (design doc §6);
    # wait it out the way the real podium poller does.
    await asyncio.sleep(3.05)
    response = await client.post(
        "/api/conductor/device-codes/poll", json={"device_code": created["device_code"]}
    )
    assert response.status == 200
    assert response.headers["Cache-Control"] == "no-store"
    payload = await response.json()
    assert set(payload) == {"status", "token", "expires_at", "user"}
    assert payload["status"] == "approved"
    assert re.match(r"^[A-Za-z0-9_-]{43}$", payload["token"])
    assert re.match(TIMESTAMP_RE, payload["expires_at"])
    assert payload["user"]["email"] == "user@example.com"
    assert re.match(r"^[0-9a-fA-F-]{36}$", payload["user"]["id"])
    assert payload["expires_at"] > created["expires_at"]
    assert payload["token"] != created["device_code"]
    assert payload["token"] != created["user_code"]

    me = await client.get("/api/conductor/me", headers=bearer_headers(payload["token"]))
    assert me.status == 200
    assert (await me.json())["user"] == payload["user"]

    # One-time consumption: the code row is deleted, so the next poll (after the
    # 3-second poll window) finds nothing and answers 404.
    await asyncio.sleep(3.05)
    replay_status, replay = await poll_device(client, created["device_code"])
    assert replay_status == 404
    assert replay["error"]["code"] == "not_found"

    counts = await client.app[KEY_DB].pool.fetchrow(
        "SELECT (SELECT COUNT(*) FROM app_tokens) AS tokens,"
        " (SELECT COUNT(*) FROM devices) AS devices,"
        " (SELECT COUNT(*) FROM services) AS services"
    )
    assert dict(counts) == {"tokens": 1, "devices": 0, "services": 0}


@pytest.mark.asyncio
async def test_poll_unknown_or_expired_code(client: TestClient) -> None:
    """Unknown device codes answer 404; malformed bodies answer 400."""
    status, body = await poll_device(client, "no-such-code")
    assert status == 404
    assert body["error"]["code"] == "not_found"
    response = await client.post("/api/conductor/device-codes/poll", json={"other": 1})
    assert response.status == 400
    response = await client.post("/api/conductor/device-codes/poll", json={})
    assert response.status == 400


@pytest.mark.asyncio
async def test_expired_device_code_is_gone(client: TestClient) -> None:
    """A code past its 5-minute window answers 404 on both the info and the poll read."""
    cookie = (await register_user(client))[2]
    _, created = await start_device_authorization(client)
    status, _ = await approve_device(client, cookie, created["user_code"])
    assert status == 204
    await client.app[KEY_DB].pool.execute(
        "UPDATE device_codes SET expires_at = '2000-01-01T00:00:00.000Z'"
    )
    info = await client.get(
        f"/api/conductor/device-codes/{created['user_code']}", headers=cookie_headers(cookie)
    )
    assert info.status == 404
    poll_status, _ = await poll_device(client, created["device_code"])
    assert poll_status == 404


@pytest.mark.asyncio
async def test_poll_stores_only_the_account_token_digest(client: TestClient) -> None:
    """The raw account token is returned once while only its digest is stored."""
    cookie = (await register_user(client))[2]
    _, created = await start_device_authorization(client)
    await approve_device(client, cookie, created["user_code"])
    _, payload = await poll_device(client, created["device_code"])
    token_hash = await client.app[KEY_DB].pool.fetchval("SELECT token_hash FROM app_tokens")
    code_count = await client.app[KEY_DB].pool.fetchval("SELECT COUNT(*) FROM device_codes")
    assert token_hash == sha256_digest(payload["token"])
    assert payload["token"].encode("utf-8") != token_hash
    assert code_count == 0  # consumed rows are deleted, not kept


@pytest.mark.asyncio
async def test_pending_code_row_records_no_user(client: TestClient) -> None:
    """A fresh code is pending with no owning user; user_id is set by approval."""
    await start_device_authorization(client)
    status, user_id, created_at, expires_at = await client.app[KEY_DB].pool.fetchrow(
        "SELECT status, user_id, created_at, expires_at FROM device_codes"
    )
    assert status == "pending"
    assert user_id is None
    assert re.match(TIMESTAMP_RE, created_at)
    assert re.match(TIMESTAMP_RE, expires_at)
