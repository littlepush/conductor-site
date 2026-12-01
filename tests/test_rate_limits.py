"""Rate limit tests (design doc §6): every fixed window trips 429 with Retry-After,
limits count on arrival (success or failure), and login_email covers website
logins and app-token exchanges together.
"""

from __future__ import annotations

import pytest
from aiohttp.test_utils import TestClient

from conductor_service.ids import format_epoch, now_epoch, now_ts
from conductor_service.keys import KEY_DB, KEY_STORE
from conductor_service.security import sha256_digest
from helpers import (
    PASSWORD,
    PUBLIC_URL,
    approve_device,
    authorize_and_register_reverse,
    create_client_token,
    create_reverse_token,
    login_user,
    poll_device,
    register_user,
    start_device_authorization,
)

USER = "user@example.com"


def retry_after(response) -> int:
    """The Retry-After header value of a 429 response."""
    value = response.headers.get("Retry-After")
    assert value is not None, "429 responses must carry Retry-After"
    return int(value)


@pytest.mark.asyncio
async def test_register_ip_limit(client: TestClient) -> None:
    """Five successful registrations per IP per hour; the sixth request answers 429."""
    for index in range(5):
        status, _, _ = await register_user(client, email=f"user{index}@example.com")
        assert status == 201
    response = await client.post(
        "/api/conductor/register", json={"email": "overflow@example.com", "password": PASSWORD}
    )
    assert response.status == 429
    assert (await response.json())["error"]["code"] == "too_many_requests"
    assert 1 <= retry_after(response) <= 3600


@pytest.mark.asyncio
async def test_login_email_limit_shared_with_app_token_exchange(client: TestClient) -> None:
    """Ten attempts per email per 15 minutes across login AND app-token exchange."""
    await register_user(client, email=USER)
    for _ in range(10):
        wrong = await client.post(
            "/api/conductor/login", json={"email": USER, "password": "wrong-password"}
        )
        assert wrong.status == 401
    response = await client.post(
        "/api/conductor/app-tokens", json={"email": USER, "password": PASSWORD}
    )
    assert response.status == 429
    assert 1 <= retry_after(response) <= 900


@pytest.mark.asyncio
async def test_login_email_limit_counts_unknown_emails_normalized(client: TestClient) -> None:
    """Unknown addresses count under their normalized form, without revealing existence."""
    for _ in range(10):
        wrong = await client.post(
            "/api/conductor/login",
            json={"email": "Ghost@Example.com", "password": "wrong-password"},
        )
        assert wrong.status == 401
    response = await client.post(
        "/api/conductor/login", json={"email": "ghost@example.com", "password": PASSWORD}
    )
    assert response.status == 429


@pytest.mark.asyncio
async def test_login_ip_limit(client: TestClient) -> None:
    """Sixty login attempts per IP per 15 minutes; failed bodies count on arrival too."""
    for _ in range(60):
        bad = await client.post("/api/conductor/login", data="not-json")
        assert bad.status == 400
    response = await client.post(
        "/api/conductor/login", json={"email": USER, "password": "wrong-password"}
    )
    assert response.status == 429
    assert 1 <= retry_after(response) <= 900


@pytest.mark.asyncio
async def test_device_create_ip_limit(client: TestClient) -> None:
    """Five authorization requests per IP per 10 minutes."""
    for _ in range(5):
        status, _ = await start_device_authorization(client)
        assert status == 201
    response = await client.post("/api/conductor/device-codes", json={"device_name": "Overflow"})
    assert response.status == 429
    assert 1 <= retry_after(response) <= 600


@pytest.mark.asyncio
async def test_device_info_ip_limit(client: TestClient) -> None:
    """Twenty confirmation-page reads per IP per 10 minutes (unauthenticated reads count too)."""
    for _ in range(20):
        response = await client.get("/api/conductor/device-codes/AAAAAAAA")
        assert response.status == 401
    response = await client.get("/api/conductor/device-codes/AAAAAAAA")
    assert response.status == 429
    assert 1 <= retry_after(response) <= 600


@pytest.mark.asyncio
async def test_device_poll_code_limit(client: TestClient) -> None:
    """One poll per device code per 3 seconds; the rapid retry answers 429."""
    _, created = await start_device_authorization(client)
    first_status, _ = await poll_device(client, created["device_code"])
    assert first_status == 200
    response = await client.post(
        "/api/conductor/device-codes/poll", json={"device_code": created["device_code"]}
    )
    assert response.status == 429
    assert 1 <= retry_after(response) <= 3


@pytest.mark.asyncio
async def test_device_poll_ip_limit(client: TestClient) -> None:
    """120 polls per IP per 10 minutes even when the bodies are invalid."""
    for _ in range(120):
        bad = await client.post("/api/conductor/device-codes/poll", data="not-json")
        assert bad.status == 400
    response = await client.post(
        "/api/conductor/device-codes/poll", json={"device_code": "anything"}
    )
    assert response.status == 429
    assert 1 <= retry_after(response) <= 600


@pytest.mark.asyncio
async def test_device_approve_user_limit(client: TestClient) -> None:
    """Ten approvals per account per 10 minutes (codes inserted directly to bypass the IP limit)."""
    cookie = (await register_user(client))[2]
    store = client.app[KEY_STORE]
    alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ"
    for index in range(11):
        user_code = f"{alphabet[index]}34567892"
        await store.create_device_code(
            code_hash=sha256_digest(f"device-code-{index}"),
            user_code_hash=sha256_digest(user_code),
            device_name=f"Bench {index}",
            created_at=now_ts(),
            expires_at=format_epoch(now_epoch() + 300),
        )
    for index in range(10):
        status, _ = await approve_device(client, cookie, f"{alphabet[index]}34567892")
        assert status == 204
    response = await client.post(
        "/api/conductor/device-codes/approve",
        json={"user_code": f"{alphabet[10]}34567892"},
        headers={"Cookie": f"conductor_session={cookie}", "Origin": PUBLIC_URL},
    )
    assert response.status == 429
    assert 1 <= retry_after(response) <= 600


@pytest.mark.asyncio
async def test_reverse_token_limit_is_thirty_per_pat_each_minute(client: TestClient) -> None:
    cookie = (await register_user(client))[2]
    registered = await authorize_and_register_reverse(client, cookie or "")
    # Use new keys because only the request count matters here; the PAT is the shared subject.
    for index in range(29):
        status, _body, _key = await create_reverse_token(
            client, registered["pat"], device_name=f"Host {index}"
        )
        assert status == 201
    response = await client.post(
        "/api/conductor/reverse-tokens",
        json={"device_name": "Overflow", "registration_key": "A" * 43},
        headers={"Authorization": f"Bearer {registered['pat']}"},
    )
    assert response.status == 429
    assert 1 <= retry_after(response) <= 60


@pytest.mark.asyncio
async def test_client_token_limit_is_thirty_per_pat_each_minute(client: TestClient) -> None:
    cookie = (await register_user(client))[2]
    registered = await authorize_and_register_reverse(client, cookie or "")
    for _ in range(30):
        status, _body = await create_client_token(
            client, registered["pat"], registered["service_id"]
        )
        assert status == 201
    response = await client.post(
        f"/api/conductor/services/{registered['service_id']}/client-tokens",
        headers={"Authorization": f"Bearer {registered['pat']}"},
    )
    assert response.status == 429
    assert 1 <= retry_after(response) <= 60


@pytest.mark.asyncio
async def test_expired_windows_reset_and_clean_up(client: TestClient) -> None:
    """A past-window counter row is deleted inside the next counting transaction."""
    await register_user(client)
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO rate_limits(scope, subject_hash, window_started_at, attempts)"
        " VALUES ('login_ip', $1, '2000-01-01T00:00:00.000Z', 59)",
        bytes([0]),
    )
    status, _, cookie = await login_user(client)
    assert status == 200
    stale = await client.app[KEY_DB].pool.fetchval(
        "SELECT COUNT(*) FROM rate_limits WHERE scope = 'login_ip'"
        " AND window_started_at = '2000-01-01T00:00:00.000Z'"
    )
    rows = await client.app[KEY_DB].pool.fetch(
        "SELECT attempts FROM rate_limits WHERE scope = 'login_ip'"
    )
    assert stale == 0
    assert len(rows) == 1 and rows[0]["attempts"] == 1
