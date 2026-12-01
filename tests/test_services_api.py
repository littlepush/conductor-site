"""Service listing and device removal tests (design doc §4, §5, §6): per-account
visibility, contract fields of the listing, offline status, and device deletion
through the account cookie or the device's own token.
"""

from __future__ import annotations

import pytest
from aiohttp.test_utils import TestClient

from helpers import (
    PUBLIC_URL,
    authorize_and_register_reverse,
    bearer_headers,
    cookie_headers,
    cookie_origin_headers,
    register_user,
)


@pytest.mark.asyncio
async def test_service_listing_contract_fields(client: TestClient) -> None:
    """The listing carries id, device_id, name, online, last_seen_at, web_url and app_base_url."""
    cookie = (await register_user(client))[2]
    payload = await authorize_and_register_reverse(client, cookie, device_name="Studio iMac")
    response = await client.get("/api/conductor/services", headers=cookie_headers(cookie))
    assert response.status == 200
    items = (await response.json())["items"]
    assert len(items) == 1
    item = items[0]
    assert item["id"] == payload["service_id"]
    assert item["device_id"] == payload["device_id"]
    assert item["name"] == "Studio iMac"
    assert item["online"] is False  # no live connection exists yet
    assert item["last_seen_at"] is None
    assert item["web_url"] == f"{PUBLIC_URL}/p/{payload['service_id']}/web/"
    assert item["app_base_url"] == f"{PUBLIC_URL}/p/{payload['service_id']}"


@pytest.mark.asyncio
async def test_services_require_authentication(client: TestClient) -> None:
    """No cookie and no bearer answers 401; the list is empty for fresh accounts."""
    assert (await client.get("/api/conductor/services")).status == 401
    cookie = (await register_user(client))[2]
    response = await client.get("/api/conductor/services", headers=cookie_headers(cookie))
    assert response.status == 200
    assert (await response.json())["items"] == []


@pytest.mark.asyncio
async def test_services_are_invisible_to_other_accounts(client: TestClient) -> None:
    """Account B never sees account A's service; B's device ids answer 404 to A."""
    cookie_a = (await register_user(client, email="alice@example.com"))[2]
    cookie_b = (await register_user(client, email="bob@example.com"))[2]
    payload = await authorize_and_register_reverse(client, cookie_a, device_name="Alice MacBook")

    response_b = await client.get("/api/conductor/services", headers=cookie_headers(cookie_b))
    assert response_b.status == 200
    assert (await response_b.json())["items"] == []

    delete_b = await client.delete(
        f"/api/conductor/devices/{payload['device_id']}",
        headers=cookie_origin_headers(cookie_b),
    )
    assert delete_b.status == 404  # other accounts' devices look like unknown ones

    response_a = await client.get("/api/conductor/services", headers=cookie_headers(cookie_a))
    assert len((await response_a.json())["items"]) == 1


@pytest.mark.asyncio
async def test_delete_device_via_account_cookie(client: TestClient) -> None:
    """The owner's cookie removes the device; the service disappears from the list."""
    cookie = (await register_user(client))[2]
    payload = await authorize_and_register_reverse(client, cookie)
    response = await client.delete(
        f"/api/conductor/devices/{payload['device_id']}",
        headers=cookie_origin_headers(cookie),
    )
    assert response.status == 204
    listing = await client.get("/api/conductor/services", headers=cookie_headers(cookie))
    assert (await listing.json())["items"] == []
    repeat = await client.delete(
        f"/api/conductor/devices/{payload['device_id']}",
        headers=cookie_origin_headers(cookie),
    )
    assert repeat.status == 404
    unknown = await client.delete(
        "/api/conductor/devices/00000000-0000-0000-0000-000000000000",
        headers=cookie_origin_headers(cookie),
    )
    assert unknown.status == 404


@pytest.mark.asyncio
async def test_delete_device_via_its_own_token(client: TestClient) -> None:
    """The reverse token removes exactly its device and then stops authenticating."""
    cookie = (await register_user(client))[2]
    payload = await authorize_and_register_reverse(client, cookie)
    headers = bearer_headers(payload["reverse_token"])

    response = await client.delete(
        f"/api/conductor/devices/{payload['device_id']}", headers=headers
    )
    assert response.status == 204
    listing = await client.get("/api/conductor/services", headers=cookie_headers(cookie))
    assert (await listing.json())["items"] == []
    # The deleted device's token no longer authenticates anything.
    assert (await client.get("/api/conductor/services", headers=headers)).status == 401
    replay = await client.delete(f"/api/conductor/devices/{payload['device_id']}", headers=headers)
    assert replay.status == 401


@pytest.mark.asyncio
async def test_reverse_token_cannot_delete_another_device(client: TestClient) -> None:
    """A valid reverse token answers 404 when pointed at a device it does not own."""
    cookie = (await register_user(client))[2]
    payload = await authorize_and_register_reverse(client, cookie)
    other_payload = await authorize_and_register_reverse(client, cookie, device_name="Second Box")
    response = await client.delete(
        f"/api/conductor/devices/{other_payload['device_id']}",
        headers=bearer_headers(payload["reverse_token"]),
    )
    assert response.status == 404
