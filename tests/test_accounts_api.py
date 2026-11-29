"""Account API tests (design doc §4, §6): register / login / logout / me, duplicate
emails, wrong passwords, cookie attributes, Origin enforcement and body strictness.
"""

from __future__ import annotations

import re

import pytest
from aiohttp.test_utils import TestClient

from conductor_service.keys import KEY_DB
from helpers import (
    PASSWORD,
    PUBLIC_URL,
    TIMESTAMP_RE,
    cookie_headers,
    cookie_origin_headers,
    login_user,
    register_user,
)


@pytest.mark.asyncio
async def test_register_returns_user_and_session_cookie(client: TestClient) -> None:
    """201 with the user payload, the fixed session cookie attributes and the §5 time format."""
    status, body, cookie = await register_user(client)
    assert status == 201
    assert body["user"]["email"] == "user@example.com"
    assert re.match(r"^[0-9a-fA-F-]{36}$", body["user"]["id"])
    assert cookie
    raw = None
    response = await client.post(
        "/api/conductor/register",
        json={"email": "cookie@example.com", "password": PASSWORD},
        headers={"Origin": PUBLIC_URL},
    )
    for value in response.headers.getall("Set-Cookie", []):
        if value.startswith("conductor_session="):
            raw = value
    assert raw is not None
    attributes = raw.split(";", 1)[1] if ";" in raw else ""
    lowered = attributes.lower()
    assert "httponly" in lowered
    assert "secure" in lowered
    assert "samesite=lax" in lowered
    assert "path=/" in lowered


@pytest.mark.asyncio
async def test_register_rejects_bad_email_shapes(client: TestClient) -> None:
    """Malformed addresses and short passwords answer 400 bad_request (design doc §5)."""
    for payload in [
        {"email": "not-an-email", "password": PASSWORD},
        {"email": "user@at-only", "password": PASSWORD},
        {"email": "user@example.com", "password": "short-7-ch"},
    ]:
        response = await client.post("/api/conductor/register", json=payload)
        assert response.status == 400, payload
        error = await response.json()
        assert error["error"]["code"] == "bad_request"


@pytest.mark.asyncio
async def test_register_rejects_bad_payload_shapes(client: TestClient) -> None:
    """Password length, missing fields, unlisted fields and wrong types answer 400."""
    cases = [
        {"email": "user@example.com", "password": "x" * 129},
        {"password": PASSWORD},
        {"email": "user@example.com"},
        {"email": "user@example.com", "password": PASSWORD, "extra": True},
        {"email": 123, "password": PASSWORD},
    ]
    for payload in cases:
        response = await client.post("/api/conductor/register", json=payload)
        assert response.status == 400, payload
        error = await response.json()
        assert error["error"]["code"] == "bad_request"


@pytest.mark.asyncio
async def test_register_rejects_non_object_body(client: TestClient) -> None:
    """A JSON array or malformed body answers 400 (never 500)."""
    response = await client.post("/api/conductor/register", data="[1,2]")
    assert response.status == 400
    response = await client.post("/api/conductor/register", data="not json")
    assert response.status == 400


@pytest.mark.asyncio
async def test_duplicate_email_conflicts_case_insensitively(client: TestClient) -> None:
    """The same address in another letter case is still a 409 conflict (design doc §5)."""
    first = await register_user(client, email="user@example.com")
    assert first[0] == 201
    response = await client.post(
        "/api/conductor/register",
        json={"email": "User@Example.com", "password": PASSWORD},
    )
    assert response.status == 409
    error = await response.json()
    assert error["error"]["code"] == "conflict"


@pytest.mark.asyncio
async def test_login_and_wrong_password_and_unknown_email(client: TestClient) -> None:
    """Login sets a cookie; wrong password and unknown email share the same 401 shape."""
    status, body, cookie = await register_user(client)
    assert status == 201
    login_status, login_body, login_cookie = await login_user(client)
    assert login_status == 200
    assert login_body["user"]["id"] == body["user"]["id"]
    assert login_cookie

    wrong = await client.post(
        "/api/conductor/login", json={"email": "user@example.com", "password": "wrong-password-1"}
    )
    assert wrong.status == 401
    unknown = await client.post(
        "/api/conductor/login", json={"email": "ghost@example.com", "password": "wrong-password-1"}
    )
    assert unknown.status == 401
    assert await wrong.json() == await unknown.json()  # no account-existence leak


@pytest.mark.asyncio
async def test_me_and_logout_flow(client: TestClient) -> None:
    """me works with the cookie, logout invalidates the session immediately."""
    _, _, cookie = await register_user(client)
    me = await client.get("/api/conductor/me", headers=cookie_headers(cookie))
    assert me.status == 200
    assert (await me.json())["user"]["email"] == "user@example.com"

    logout = await client.post("/api/conductor/logout", headers=cookie_origin_headers(cookie))
    assert logout.status == 204

    me_again = await client.get("/api/conductor/me", headers=cookie_headers(cookie))
    assert me_again.status == 401
    logout_again = await client.post(
        "/api/conductor/logout",
        headers=cookie_origin_headers(cookie),
    )
    assert logout_again.status == 401


@pytest.mark.asyncio
async def test_logout_clears_cookie_and_requires_session(client: TestClient) -> None:
    """Logout expires the cookie value and answers 401 without a valid session."""
    response = await client.post("/api/conductor/logout")
    assert response.status == 401
    _, _, cookie = await register_user(client)
    response = await client.post(
        "/api/conductor/logout",
        headers=cookie_origin_headers(cookie),
    )
    assert response.status == 204
    cleared = [
        raw
        for raw in response.headers.getall("Set-Cookie", [])
        if raw.startswith("conductor_session=")
    ]
    assert cleared, "logout must send an expiring Set-Cookie"
    assert "max-age=0" in cleared[0].lower() or "expires=Thu, 01 Jan 1970" in cleared[0]


@pytest.mark.asyncio
async def test_me_with_garbage_cookie_is_unauthorized(client: TestClient) -> None:
    """An unknown session credential answers 401."""
    me = await client.get("/api/conductor/me", headers=cookie_headers("forged-token-value"))
    assert me.status == 401
    error = await me.json()
    assert error["error"]["code"] == "unauthorized"


@pytest.mark.asyncio
async def test_state_changing_cookie_requests_require_site_origin(client: TestClient) -> None:
    """POST with cookies but without (or with a foreign) Origin answers 403 (design doc §4)."""
    _, _, cookie = await register_user(client)
    no_origin = await client.post("/api/conductor/logout", headers=cookie_headers(cookie))
    assert no_origin.status == 403
    foreign = await client.post(
        "/api/conductor/logout",
        headers={"Cookie": f"conductor_session={cookie}", "Origin": "https://evil.example"},
    )
    assert foreign.status == 403
    assert (await foreign.json())["error"]["code"] == "forbidden"


@pytest.mark.asyncio
async def test_get_requests_need_no_origin(client: TestClient) -> None:
    """GET with the cookie and no Origin header works (design doc §4 limits Origin to state changes)."""
    _, _, cookie = await register_user(client)
    me = await client.get("/api/conductor/me", headers=cookie_headers(cookie))
    assert me.status == 200


@pytest.mark.asyncio
async def test_unknown_route_and_method_use_error_shape(client: TestClient) -> None:
    """Router-level 404/405 answers wear the uniform JSON error shape."""
    response = await client.get("/api/conductor/nope")
    assert response.status == 404
    assert (await response.json())["error"]["code"] == "not_found"
    response = await client.put("/api/conductor/me")
    assert response.status == 405


@pytest.mark.asyncio
async def test_timestamps_use_the_fixed_format(client: TestClient) -> None:
    """Every persisted timestamp matches YYYY-MM-DDTHH:MM:SS.sssZ (design doc §5)."""
    await register_user(client)
    rows = await client.app[KEY_DB].pool.fetch("SELECT created_at, expires_at FROM web_sessions")
    assert rows
    for created_at, expires_at in rows:
        assert re.match(TIMESTAMP_RE, created_at)
        assert re.match(TIMESTAMP_RE, expires_at)


@pytest.mark.asyncio
async def test_expired_sessions_are_cleaned_on_next_write(client: TestClient) -> None:
    """Logging in again removes expired session rows in the same transaction (design doc §5)."""
    _, _, first = await register_user(client)
    await set_expired(client)
    _, _, second = await login_user(client)
    count = await client.app[KEY_DB].pool.fetchval("SELECT COUNT(*) FROM web_sessions")
    assert count == 1
    assert second != first


async def set_expired(client: TestClient) -> None:
    """Expire every session row directly in PostgreSQL."""
    await client.app[KEY_DB].pool.execute(
        "UPDATE web_sessions SET expires_at = '2000-01-01T00:00:00.000Z'"
    )
