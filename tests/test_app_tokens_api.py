"""iOS app token API tests (design doc §6): credential exchange, fixed expiry and
revocation, and the shared login rate-limit scope.
"""

from __future__ import annotations

import re

import pytest
from aiohttp.test_utils import TestClient

from conductor_service.external_providers import pkce_challenge
from conductor_service.keys import KEY_DB, KEY_STORE
from conductor_service.security import sha256_digest
from helpers import (
    PASSWORD,
    TIMESTAMP_RE,
    bearer_headers,
    register_user,
)

APP_CODE = "A" * 43
APP_CODE_VERIFIER = "g" * 43


@pytest.mark.asyncio
async def test_exchange_credentials_for_app_token(client: TestClient) -> None:
    """201 returns the raw token once, with a fixed expiry and the account payload."""
    await register_user(client, email="ios@example.com")
    response = await client.post(
        "/api/conductor/app-tokens", json={"email": "ios@example.com", "password": PASSWORD}
    )
    assert response.status == 201
    body = await response.json()
    assert body["token"]
    assert body["user"]["email"] == "ios@example.com"
    assert re.match(TIMESTAMP_RE, body["expires_at"])


@pytest.mark.asyncio
async def test_exchange_rejects_bad_credentials(client: TestClient) -> None:
    """Wrong password and unknown email answer the same 401; bad shapes answer 400."""
    await register_user(client)
    wrong = await client.post(
        "/api/conductor/app-tokens",
        json={"email": "user@example.com", "password": "wrong-password"},
    )
    assert wrong.status == 401
    unknown = await client.post(
        "/api/conductor/app-tokens",
        json={"email": "ghost@example.com", "password": "wrong-password"},
    )
    assert unknown.status == 401
    assert await wrong.json() == await unknown.json()
    malformed = await client.post("/api/conductor/app-tokens", json={"email": "user@example.com"})
    assert malformed.status == 400


@pytest.mark.asyncio
async def test_exchange_login_code_validates_shape_and_preserves_code_after_wrong_verifier(
    client: TestClient,
) -> None:
    """Malformed fields are 400; a wrong verifier is 401 and does not consume the code."""
    await register_user(client, email="external@example.com")
    user_id = await client.app[KEY_DB].pool.fetchval(
        "SELECT id FROM users WHERE email = 'external@example.com'"
    )
    await client.app[KEY_STORE].create_app_login_code(
        code_hash=sha256_digest(APP_CODE),
        user_id=user_id,
        code_challenge=pkce_challenge(APP_CODE_VERIFIER),
        now="2026-12-01T00:00:00.000Z",
        expires_at="2999-12-01T00:01:00.000Z",
    )

    malformed = await client.post(
        "/api/conductor/app-tokens/exchange",
        json={"code": "B" * 43, "code_verifier": APP_CODE_VERIFIER},
    )
    assert malformed.status == 400
    assert malformed.headers["Cache-Control"] == "no-store"
    wrong_content_type = await client.post(
        "/api/conductor/app-tokens/exchange",
        data=f'{{"code":"{APP_CODE}","code_verifier":"{APP_CODE_VERIFIER}"}}',
        headers={"Content-Type": "text/plain"},
    )
    assert wrong_content_type.status == 400

    wrong = await client.post(
        "/api/conductor/app-tokens/exchange",
        json={"code": APP_CODE, "code_verifier": "Q" * 43},
    )
    assert wrong.status == 401
    assert wrong.headers["Cache-Control"] == "no-store"

    accepted = await client.post(
        "/api/conductor/app-tokens/exchange",
        json={"code": APP_CODE, "code_verifier": APP_CODE_VERIFIER},
    )
    assert accepted.status == 201
    assert (await accepted.json())["user"]["email"] == "external@example.com"


@pytest.mark.asyncio
async def test_bearer_token_authenticates_me(client: TestClient) -> None:
    """The app token works as an iOS bearer credential on /me."""
    await register_user(client)
    response = await client.post(
        "/api/conductor/app-tokens", json={"email": "user@example.com", "password": PASSWORD}
    )
    token = (await response.json())["token"]
    me = await client.get("/api/conductor/me", headers=bearer_headers(token))
    assert me.status == 200
    assert (await me.json())["user"]["email"] == "user@example.com"


@pytest.mark.asyncio
async def test_revoke_current_token(client: TestClient) -> None:
    """DELETE /app-tokens/current revokes exactly that token, immediately."""
    await register_user(client)
    first = await client.post(
        "/api/conductor/app-tokens", json={"email": "user@example.com", "password": PASSWORD}
    )
    second = await client.post(
        "/api/conductor/app-tokens", json={"email": "user@example.com", "password": PASSWORD}
    )
    token = (await first.json())["token"]
    other = (await second.json())["token"]

    response = await client.delete(
        "/api/conductor/app-tokens/current", headers=bearer_headers(token)
    )
    assert response.status == 204
    assert (await client.get("/api/conductor/me", headers=bearer_headers(token))).status == 401
    # The other token survives; deleting another account's token is not possible.
    assert (await client.get("/api/conductor/me", headers=bearer_headers(other))).status == 200
    assert (await client.delete("/api/conductor/app-tokens/current")).status == 401
    forged = await client.delete(
        "/api/conductor/app-tokens/current", headers=bearer_headers("forged-token")
    )
    assert forged.status == 401
    assert (await client.get("/api/conductor/me", headers=bearer_headers(other))).status == 200


@pytest.mark.asyncio
async def test_expired_app_token_is_unauthorized(client: TestClient) -> None:
    """An expired token row no longer authenticates (expiry decided at read time)."""
    await register_user(client)
    response = await client.post(
        "/api/conductor/app-tokens", json={"email": "user@example.com", "password": PASSWORD}
    )
    token = (await response.json())["token"]
    await client.app[KEY_DB].pool.execute(
        "UPDATE app_tokens SET expires_at = '2000-01-01T00:00:00.000Z'"
    )
    me = await client.get("/api/conductor/me", headers=bearer_headers(token))
    assert me.status == 401
