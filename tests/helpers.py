"""Shared account helpers for the conductor service tests.

Test modules import these from this module (not from ``conftest``) so the
import never collides with another package's conftest: several packages in
this workspace ship a top-level ``conftest.py``, and an explicit
``from conftest import ...`` would resolve to whichever one Python cached
first. Fixtures stay in ``conftest.py`` (pytest collects them by path);
everything a test file names explicitly lives here under a unique module
name.

Usage examples:
    async def test_me(client):
        status, body, cookie = await register_user(client)
        assert status == 201
"""

from __future__ import annotations

import asyncio
import secrets

import aiohttp
from aiohttp.test_utils import TestClient

from conductor_service.keys import KEY_DB

PUBLIC_URL = "https://conductor.example"
PASSWORD = "correct-horse-battery"

# Fixed storage format of design doc §5: YYYY-MM-DDTHH:MM:SS.sssZ.
TIMESTAMP_RE = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$"


async def register_user(
    client: TestClient,
    email: str = "user@example.com",
    password: str = PASSWORD,
    *,
    with_origin: bool = True,
) -> tuple[int, dict, str | None]:
    """Register an account; returns (status, body, session cookie value)."""
    headers = {"Origin": PUBLIC_URL} if with_origin else None
    response = await client.post(
        "/api/conductor/register", json={"email": email, "password": password}, headers=headers
    )
    body = await response.json()
    return response.status, body, session_cookie(response)


async def login_user(
    client: TestClient, email: str = "user@example.com", password: str = PASSWORD
) -> tuple[int, dict, str | None]:
    """Log in through the public API; returns (status, body, session cookie value)."""
    response = await client.post(
        "/api/conductor/login",
        json={"email": email, "password": password},
        headers={"Origin": PUBLIC_URL},
    )
    body = await response.json()
    return response.status, body, session_cookie(response)


def session_cookie(response: aiohttp.ClientResponse) -> str | None:
    """The conductor_session value of a Set-Cookie header (None when not set)."""
    for raw in response.headers.getall("Set-Cookie", []):
        first = raw.split(";", 1)[0]
        name, _, value = first.partition("=")
        if name.strip() == "conductor_session":
            return value
    return None


def cookie_headers(token: str) -> dict[str, str]:
    """Plain Cookie header (GET requests need no Origin)."""
    return {"Cookie": f"conductor_session={token}"}


def cookie_origin_headers(token: str) -> dict[str, str]:
    """Cookie + Origin headers for state-changing browser requests."""
    return {"Cookie": f"conductor_session={token}", "Origin": PUBLIC_URL}


def bearer_headers(token: str) -> dict[str, str]:
    """The iOS / podium bearer credential header."""
    return {"Authorization": f"Bearer {token}"}


async def start_device_authorization(
    client: TestClient, device_name: str = "Study MacBook"
) -> tuple[int, dict]:
    """Ask for a device code pair through the public API."""
    response = await client.post("/api/conductor/device-codes", json={"device_name": device_name})
    return response.status, await response.json()


async def approve_device(client: TestClient, cookie_token: str, user_code: str) -> tuple[int, dict]:
    """Approve a pending code through the public API (signed-in browser step)."""
    response = await client.post(
        "/api/conductor/device-codes/approve",
        json={"user_code": user_code},
        headers=cookie_origin_headers(cookie_token),
    )
    body = {}
    if response.status != 204:
        body = await response.json()
    return response.status, body


async def poll_device(client: TestClient, device_code: str) -> tuple[int, dict]:
    """Poll a device code through the public API (podium step)."""
    response = await client.post(
        "/api/conductor/device-codes/poll", json={"device_code": device_code}
    )
    return response.status, await response.json()


async def run_device_authorization(
    client: TestClient,
    cookie_token: str,
    device_name: str = "Study MacBook",
) -> dict:
    """The full journey: create -> approve -> poll until approved; returns the poll payload."""
    _, created = await start_device_authorization(client, device_name)
    status, _ = await approve_device(client, cookie_token, created["user_code"])
    assert status == 204, f"approve failed: {status}"
    for _ in range(10):
        status, payload = await poll_device(client, created["device_code"])
        if status == 200 and payload.get("status") == "approved":
            return payload
        await asyncio.sleep(0)
    raise AssertionError("device authorization never reached approved")


async def create_reverse_token(
    client: TestClient,
    pat: str,
    device_name: str = "Study MacBook",
    registration_key: str | None = None,
) -> tuple[int, dict, str]:
    """Register one podium and return status, response, and its reusable registration key."""
    key = registration_key or secrets.token_urlsafe(32)
    response = await client.post(
        "/api/conductor/reverse-tokens",
        json={"device_name": device_name, "registration_key": key},
        headers=bearer_headers(pat),
    )
    return response.status, await response.json(), key


async def authorize_and_register_reverse(
    client: TestClient,
    cookie_token: str,
    device_name: str = "Study MacBook",
) -> dict:
    """Sign in a podium with a device code, then register its reverse connection."""
    login = await run_device_authorization(client, cookie_token, device_name)
    status, registration, _key = await create_reverse_token(
        client, login["token"], device_name=device_name
    )
    assert status == 201, registration
    return {**registration, "pat": login["token"]}


async def create_client_token(client: TestClient, pat: str, service_id: str) -> tuple[int, dict]:
    """Issue one client credential for a service."""
    response = await client.post(
        f"/api/conductor/services/{service_id}/client-tokens",
        headers=bearer_headers(pat),
    )
    return response.status, await response.json()


async def set_rows_expired(client: TestClient, table: str, key_column: str, key_value) -> None:
    """Push one row's expiry into the past through the application pool."""
    await client.app[KEY_DB].pool.execute(
        f"UPDATE {table} SET expires_at = '2000-01-01T00:00:00.000Z' WHERE {key_column} = $1",
        key_value,
    )
