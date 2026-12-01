"""Request-body rules (design doc §6 and the repository validation rule):
the write endpoints whose contract row lists no request fields accept an
absent body or an empty JSON object and answer 400 to anything else (an
attached field is an unlisted field); the read endpoints never read a body
and ignore whatever is attached — reads do not validate.
"""

from __future__ import annotations

import pytest
from aiohttp.test_utils import TestClient

from helpers import (
    PASSWORD,
    authorize_and_register_reverse,
    bearer_headers,
    cookie_headers,
    cookie_origin_headers,
    register_user,
    start_device_authorization,
)


@pytest.mark.asyncio
async def test_logout_rejects_a_request_body(client: TestClient) -> None:
    """An attached field on the body-less logout endpoint answers 400."""
    cookie = (await register_user(client))[2]
    response = await client.post(
        "/api/conductor/logout",
        json={"unexpected": "field"},
        headers=cookie_origin_headers(cookie),
    )
    assert response.status == 400
    assert (await response.json())["error"]["code"] == "bad_request"


@pytest.mark.asyncio
async def test_logout_accepts_an_empty_object_body(client: TestClient) -> None:
    """`{}` carries no fields, so the request still signs the session out."""
    cookie = (await register_user(client))[2]
    response = await client.post(
        "/api/conductor/logout", json={}, headers=cookie_origin_headers(cookie)
    )
    assert response.status == 204


@pytest.mark.asyncio
async def test_app_token_revocation_rejects_a_request_body(client: TestClient) -> None:
    """The body guard runs before the revocation: 400, and the token survives."""
    await register_user(client)
    response = await client.post(
        "/api/conductor/app-tokens", json={"email": "user@example.com", "password": PASSWORD}
    )
    assert response.status == 201
    token = (await response.json())["token"]

    rejected = await client.delete(
        "/api/conductor/app-tokens/current",
        json={"unexpected": True},
        headers=bearer_headers(token),
    )
    assert rejected.status == 400
    assert (await rejected.json())["error"]["code"] == "bad_request"

    revoked = await client.delete(
        "/api/conductor/app-tokens/current", headers=bearer_headers(token)
    )
    assert revoked.status == 204


@pytest.mark.asyncio
async def test_delete_device_rejects_a_request_body(client: TestClient) -> None:
    """A body on the device deletion endpoint answers 400 and deletes nothing."""
    cookie = (await register_user(client))[2]
    payload = await authorize_and_register_reverse(client, cookie, device_name="Guard MacBook")
    response = await client.delete(
        f"/api/conductor/devices/{payload['device_id']}",
        json={"unexpected": True},
        headers=cookie_origin_headers(cookie),
    )
    assert response.status == 400
    assert (await response.json())["error"]["code"] == "bad_request"

    listing = await client.get("/api/conductor/services", headers=cookie_headers(cookie))
    assert len((await listing.json())["items"]) == 1  # the service is untouched


@pytest.mark.asyncio
async def test_reads_ignore_attached_request_bodies(client: TestClient) -> None:
    """GET endpoints never read the body: an attached body is ignored, not rejected."""
    cookie = (await register_user(client))[2]
    _, created = await start_device_authorization(client)

    me = await client.get(
        "/api/conductor/me", json={"unexpected": True}, headers=cookie_headers(cookie)
    )
    assert me.status == 200
    assert (await me.json())["user"]["email"] == "user@example.com"

    services = await client.get(
        "/api/conductor/services", json={"unexpected": True}, headers=cookie_headers(cookie)
    )
    assert services.status == 200
    assert (await services.json())["items"] == []

    info = await client.get(
        f"/api/conductor/device-codes/{created['user_code']}",
        json={"unexpected": True},
        headers=cookie_headers(cookie),
    )
    assert info.status == 200
    assert (await info.json())["device_name"] == "Study MacBook"
