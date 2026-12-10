"""Team membership initialization, creation, roles, and rename tests."""

from __future__ import annotations

import asyncio

import pytest
from aiohttp.test_utils import TestClient

from conductor_service.keys import KEY_DB
from conductor_service.store import Store
from helpers import PASSWORD, cookie_headers, cookie_origin_headers, login_user, register_user

PREFIX = "/api/conductor/team/v1"


@pytest.mark.asyncio
async def test_registration_creates_one_default_owner_membership(client: TestClient) -> None:
    status, body, cookie = await register_user(client)
    assert status == 201 and cookie is not None

    memberships = await client.app[KEY_DB].pool.fetch(
        "SELECT t.id, t.name, m.role FROM team_memberships m"
        " JOIN teams t ON t.id = m.team_id WHERE m.user_id = $1",
        body["user"]["id"],
    )
    assert [(row["name"], row["role"]) for row in memberships] == [("user_default_team", "owner")]

    response = await client.get(f"{PREFIX}/teams", headers=cookie_headers(cookie))
    assert response.status == 200
    listed = await response.json()
    assert listed["total"] == 1
    assert listed["items"][0]["role"] == "owner"


@pytest.mark.asyncio
async def test_concurrent_login_creates_only_one_default_team(client: TestClient) -> None:
    status, body, _cookie = await register_user(client)
    assert status == 201
    user_id = body["user"]["id"]
    team_id = await client.app[KEY_DB].pool.fetchval(
        "DELETE FROM team_memberships WHERE user_id = $1 RETURNING team_id", user_id
    )
    await client.app[KEY_DB].pool.execute("DELETE FROM teams WHERE id = $1", team_id)

    first, second = await asyncio.gather(
        login_user(client),
        login_user(client),
    )
    assert first[0] == 200
    assert second[0] == 200
    assert (
        await client.app[KEY_DB].pool.fetchval(
            "SELECT COUNT(*) FROM team_memberships WHERE user_id = $1", user_id
        )
        == 1
    )
    assert (
        await client.app[KEY_DB].pool.fetchval(
            "SELECT COUNT(*) FROM teams t JOIN team_memberships m ON m.team_id = t.id"
            " WHERE m.user_id = $1 AND t.name = 'user_default_team'",
            user_id,
        )
        == 1
    )


@pytest.mark.asyncio
async def test_existing_member_gets_no_default_team_and_cannot_use_owner_actions(
    client: TestClient,
) -> None:
    _, owner_body, owner_cookie = await register_user(client, email="owner@example.com")
    _, member_body, _member_cookie = await register_user(client, email="member@example.com")
    assert owner_cookie is not None
    owner_team_id = await client.app[KEY_DB].pool.fetchval(
        "SELECT team_id FROM team_memberships WHERE user_id = $1",
        owner_body["user"]["id"],
    )
    member_team_id = await client.app[KEY_DB].pool.fetchval(
        "DELETE FROM team_memberships WHERE user_id = $1 RETURNING team_id",
        member_body["user"]["id"],
    )
    await client.app[KEY_DB].pool.execute("DELETE FROM teams WHERE id = $1", member_team_id)
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO team_memberships(team_id, user_id, role, created_at)"
        " VALUES ($1, $2, 'member', CURRENT_TIMESTAMP)",
        owner_team_id,
        member_body["user"]["id"],
    )

    status, _body, member_cookie = await login_user(client, email="member@example.com")
    assert status == 200 and member_cookie is not None
    response = await client.get(f"{PREFIX}/teams", headers=cookie_headers(member_cookie))
    listed = await response.json()
    assert listed["total"] == 1
    assert listed["items"][0]["id"] == str(owner_team_id)
    assert listed["items"][0]["role"] == "member"

    renamed = await client.patch(
        f"{PREFIX}/teams/{owner_team_id}",
        json={"name": "Not allowed"},
        headers=cookie_origin_headers(member_cookie),
    )
    assert renamed.status == 404
    iam = await client.post(
        f"{PREFIX}/teams/{owner_team_id}/iam-accounts",
        json={"name": "Not allowed", "permissions": ["tasks:read"]},
        headers=cookie_origin_headers(member_cookie),
    )
    assert iam.status == 404


@pytest.mark.asyncio
async def test_owner_can_rename_and_create_another_team(client: TestClient) -> None:
    _, body, cookie = await register_user(client)
    assert cookie is not None
    original_id = await client.app[KEY_DB].pool.fetchval(
        "SELECT team_id FROM team_memberships WHERE user_id = $1", body["user"]["id"]
    )

    renamed = await client.patch(
        f"{PREFIX}/teams/{original_id}",
        json={"name": "Renamed Team"},
        headers=cookie_origin_headers(cookie),
    )
    assert renamed.status == 200
    assert (await renamed.json())["id"] == str(original_id)

    created = await client.post(
        f"{PREFIX}/teams",
        json={"name": "Another Team"},
        headers=cookie_origin_headers(cookie),
    )
    assert created.status == 201
    created_body = await created.json()
    assert created_body["role"] == "owner"
    assert created_body["id"] != str(original_id)

    rejected_override = await client.post(
        f"{PREFIX}/teams",
        json={"name": "Invalid", "owner_user_id": body["user"]["id"]},
        headers=cookie_origin_headers(cookie),
    )
    assert rejected_override.status == 400

    login_status, _login_body, _login_cookie = await login_user(client)
    assert login_status == 200
    names = await client.app[KEY_DB].pool.fetch(
        "SELECT t.id, t.name FROM teams t JOIN team_memberships m ON m.team_id = t.id"
        " WHERE m.user_id = $1 ORDER BY t.name",
        body["user"]["id"],
    )
    assert [(str(row["id"]), row["name"]) for row in names] == sorted(
        [(str(original_id), "Renamed Team"), (created_body["id"], "Another Team")],
        key=lambda item: item[1],
    )


@pytest.mark.asyncio
async def test_failed_authentication_and_failed_initialization_create_no_team(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    failed_login = await client.post(
        "/api/conductor/login",
        json={"email": "missing@example.com", "password": PASSWORD},
    )
    assert failed_login.status == 401
    assert await client.app[KEY_DB].pool.fetchval("SELECT COUNT(*) FROM teams") == 0

    async def fail_initialization(_store, _transaction, _user_id: str) -> None:
        raise RuntimeError("injected Team initialization failure")

    monkeypatch.setattr(Store, "_ensure_team_membership", fail_initialization)
    failed_registration = await client.post(
        "/api/conductor/register",
        json={"email": "rollback@example.com", "password": PASSWORD},
    )
    assert failed_registration.status == 500
    assert (
        await client.app[KEY_DB].pool.fetchval(
            "SELECT COUNT(*) FROM users WHERE email = 'rollback@example.com'"
        )
        == 0
    )
    assert await client.app[KEY_DB].pool.fetchval("SELECT COUNT(*) FROM teams") == 0
    assert await client.app[KEY_DB].pool.fetchval("SELECT COUNT(*) FROM team_memberships") == 0
