"""Team ownership, IAM, encrypted endpoint, and idempotency tests."""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta

import asyncpg
import pytest
from aiohttp.test_utils import TestClient
from tests.helpers import (
    bearer_headers,
    cookie_headers,
    cookie_origin_headers,
    register_user,
)

from conductor_service.keys import KEY_DB, KEY_TEAM_STORE
from conductor_service.team_store import RequestResourceIds, canonical_request_hash

PREFIX = "/api/conductor/team/v1"


async def _create_team(client: TestClient, name: str = "Example Company") -> tuple[str, str]:
    status, user, cookie = await register_user(client)
    assert status == 201 and cookie is not None
    response = await client.post(
        f"{PREFIX}/teams",
        json={"name": name},
        headers=cookie_origin_headers(cookie),
    )
    assert response.status == 201, await response.text()
    team = await response.json()
    return team["id"], cookie


async def _create_iam(
    client: TestClient,
    team_id: str,
    cookie: str,
    permissions: list[str],
) -> tuple[str, str]:
    response = await client.post(
        f"{PREFIX}/teams/{team_id}/iam-accounts",
        json={"name": "Automation", "permissions": permissions},
        headers=cookie_origin_headers(cookie),
    )
    assert response.status == 201, await response.text()
    account = await response.json()
    response = await client.post(
        f"{PREFIX}/teams/{team_id}/iam-accounts/{account['id']}/credentials",
        json={"ttl_seconds": 3600},
        headers=cookie_origin_headers(cookie),
    )
    assert response.status == 201, await response.text()
    credential = await response.json()
    return account["id"], credential["token"]


async def _create_session_foundation(
    client: TestClient, team_id: str
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    image_id = uuid.uuid4()
    endpoint_id = uuid.uuid4()
    cluster_id = uuid.uuid4()
    now = datetime.now(UTC)
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO team_images("
        " id, team_id, base_image_id, name, reference, architecture,"
        " runtime_contract_version, podium_version, baton_version, provider_versions,"
        " enabled, created_at)"
        " VALUES ($1, NULL, NULL, 'Official', $2, 'amd64', 1, '1.0', '1.0', $3, true, $4)",
        image_id,
        f"registry.example.test/runtime@sha256:{image_id.hex}",
        json.dumps({"codex": "1.0", "opencode": "1.0"}),
        now,
    )
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO team_llm_endpoints("
        " team_id, id, name, provider, auth_mode, protocol, base_url, models,"
        " encrypted_api_key, revision, enabled, created_at, updated_at)"
        " VALUES ($1, $2, 'Endpoint', 'codex', 'token', 'openai_responses',"
        " 'https://llm.example.test/v1', ARRAY['model-a'], $3, 1, true, $4, $4)",
        uuid.UUID(team_id),
        endpoint_id,
        b"encrypted-test-value",
        now,
    )
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO team_runtime_clusters("
        " team_id, id, image_id, replicas, desired_replicas, max_baton_processes,"
        " shared_volume_id, state_storage, state, failure_code, created_at, updated_at)"
        " VALUES ($1, $2, $3, 1, 1, 10, NULL, $4, 'ready', NULL, $5, $5)",
        uuid.UUID(team_id),
        cluster_id,
        image_id,
        json.dumps({"mode": "team_shared"}),
        now,
    )
    return image_id, endpoint_id, cluster_id


async def _insert_session(
    connection: asyncpg.Connection,
    *,
    team_id: str,
    session_id: uuid.UUID,
    cluster_id: uuid.UUID,
    endpoint_id: uuid.UUID,
    home_instance_id: uuid.UUID | None = None,
    owner_instance_id: uuid.UUID | None = None,
) -> None:
    now = datetime.now(UTC)
    await connection.execute(
        "INSERT INTO team_agent_sessions("
        " team_id, id, cluster_id, home_instance_id, owner_instance_id, provider, model,"
        " endpoint_id, endpoint_revision, endpoint_snapshot, encrypted_api_key, workspace,"
        " created_at, updated_at)"
        " VALUES ($1, $2, $3, $4, $5, 'codex', 'model-a', $6, 1, $7, $8, $9, $10, $10)",
        uuid.UUID(team_id),
        session_id,
        cluster_id,
        home_instance_id,
        owner_instance_id,
        endpoint_id,
        json.dumps({"endpoint_id": str(endpoint_id), "revision": 1}),
        b"encrypted-test-value",
        json.dumps({"kind": "private"}),
        now,
    )


@pytest.mark.asyncio
async def test_iam_expiry_revocation_permissions_and_cross_team_isolation(
    client: TestClient,
) -> None:
    team_id, cookie = await _create_team(client)
    account_id, token = await _create_iam(client, team_id, cookie, ["tasks:read"])

    response = await client.get(f"{PREFIX}/teams/{team_id}", headers=bearer_headers(token))
    assert response.status == 200

    response = await client.get(
        f"{PREFIX}/teams/{team_id}/iam-accounts",
        headers=bearer_headers(token),
    )
    assert response.status == 401

    second = await client.post(
        f"{PREFIX}/teams",
        json={"name": "Second Company"},
        headers=cookie_origin_headers(cookie),
    )
    assert second.status == 201
    second_id = (await second.json())["id"]
    cross = await client.get(f"{PREFIX}/teams/{second_id}", headers=bearer_headers(token))
    assert cross.status == 404

    credentials = await client.get(
        f"{PREFIX}/teams/{team_id}/iam-accounts/{account_id}/credentials",
        headers=cookie_headers(cookie),
    )
    credential_id = (await credentials.json())["items"][0]["id"]
    revoked = await client.delete(
        f"{PREFIX}/teams/{team_id}/iam-accounts/{account_id}/credentials/{credential_id}",
        headers=cookie_origin_headers(cookie),
    )
    assert revoked.status == 204
    rejected = await client.get(f"{PREFIX}/teams/{team_id}", headers=bearer_headers(token))
    assert rejected.status == 401

    _same_account, expiring_token = await _create_iam(client, team_id, cookie, ["config:read"])
    await client.app[KEY_DB].pool.execute(
        "UPDATE team_iam_credentials SET created_at = $1, expires_at = $2 WHERE token_hash = $3",
        datetime.now(UTC) - timedelta(hours=2),
        datetime.now(UTC) - timedelta(hours=1),
        hashlib.sha256(expiring_token.encode()).digest(),
    )
    expired = await client.get(f"{PREFIX}/teams/{team_id}", headers=bearer_headers(expiring_token))
    assert expired.status == 401

    disabled_account, disabled_token = await _create_iam(client, team_id, cookie, ["config:read"])
    disabled = await client.patch(
        f"{PREFIX}/teams/{team_id}/iam-accounts/{disabled_account}",
        json={"enabled": False},
        headers=cookie_origin_headers(cookie),
    )
    assert disabled.status == 200
    rejected = await client.get(f"{PREFIX}/teams/{team_id}", headers=bearer_headers(disabled_token))
    assert rejected.status == 401


@pytest.mark.asyncio
async def test_endpoint_token_is_encrypted_snapshotted_and_never_returned(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    team_id, cookie = await _create_team(client)
    _account_id, token = await _create_iam(client, team_id, cookie, ["config:read", "config:write"])
    secret = "endpoint-secret-value"
    response = await client.post(
        f"{PREFIX}/teams/{team_id}/llm-endpoints",
        json={
            "name": "Primary Codex",
            "provider": "codex",
            "auth_mode": "token",
            "protocol": "openai_responses",
            "base_url": "https://llm.example.test/v1/",
            "models": ["model-a"],
            "api_key": secret,
        },
        headers=bearer_headers(token),
    )
    assert response.status == 201, await response.text()
    endpoint = await response.json()
    assert "api_key" not in endpoint
    assert endpoint["has_api_key"] is True
    assert endpoint["base_url"] == "https://llm.example.test/v1"

    encrypted = await client.app[KEY_DB].pool.fetchval(
        "SELECT encrypted_api_key FROM team_llm_endpoints WHERE id = $1",
        uuid.UUID(endpoint["id"]),
    )
    assert secret.encode() not in bytes(encrypted)

    store = client.app[KEY_TEAM_STORE]
    snapshot = await store.endpoint_snapshot(team_id, endpoint["id"], "model-a")
    assert snapshot is not None
    assert snapshot.value == {
        "endpoint_id": endpoint["id"],
        "revision": 1,
        "provider": "codex",
        "auth_mode": "token",
        "protocol": "openai_responses",
        "base_url": "https://llm.example.test/v1",
        "model": "model-a",
    }

    response = await client.patch(
        f"{PREFIX}/teams/{team_id}/llm-endpoints/{endpoint['id']}",
        json={"name": "Renamed Codex"},
        headers={**bearer_headers(token), "If-Match": '"1"'},
    )
    assert response.status == 200
    assert (await response.json())["revision"] == 2
    assert store.decrypt_endpoint_snapshot(team_id, snapshot) == secret

    listed = await client.get(
        f"{PREFIX}/teams/{team_id}/llm-endpoints", headers=bearer_headers(token)
    )
    listed_text = await listed.text()
    assert listed.status == 200
    assert secret not in listed_text
    assert secret not in caplog.text

    unsupported = await client.post(
        f"{PREFIX}/teams/{team_id}/llm-endpoints",
        json={
            "name": "Unsupported",
            "provider": "codex",
            "auth_mode": "oauth",
            "protocol": "openai_responses",
            "base_url": "https://llm.example.test/v1",
            "models": ["model-a"],
            "api_key": "not-stored",
        },
        headers=bearer_headers(token),
    )
    assert unsupported.status == 400
    assert unsupported.headers["Cache-Control"] == "no-store"
    assert (await unsupported.json())["error"]["code"] == "unsupported_auth_mode"


@pytest.mark.asyncio
async def test_concurrent_request_keys_are_single_and_detect_conflicts(client: TestClient) -> None:
    team_id, _cookie = await _create_team(client)
    _image_id, endpoint_id, cluster_id = await _create_session_foundation(client, team_id)
    store = client.app[KEY_TEAM_STORE]
    request_hash = canonical_request_hash({"text": "same request", "model": "model-a"})

    async def create_session(connection: asyncpg.Connection) -> RequestResourceIds:
        session_id = uuid.uuid4()
        await _insert_session(
            connection,
            team_id=team_id,
            session_id=session_id,
            cluster_id=cluster_id,
            endpoint_id=endpoint_id,
        )
        return RequestResourceIds(session_id=str(session_id))

    first, second = await asyncio.gather(
        store.execute_idempotent_request(
            team_id=team_id,
            operation="create_session",
            parent_id="",
            key="same-key",
            request_hash=request_hash,
            create_resource=create_session,
        ),
        store.execute_idempotent_request(
            team_id=team_id,
            operation="create_session",
            parent_id="",
            key="same-key",
            request_hash=request_hash,
            create_resource=create_session,
        ),
    )
    assert {first.status, second.status} == {"created", "replayed"}
    assert first.id == second.id
    assert first.session_id == second.session_id
    assert (
        await client.app[KEY_DB].pool.fetchval(
            "SELECT COUNT(*) FROM team_request_keys WHERE team_id = $1",
            uuid.UUID(team_id),
        )
        == 1
    )
    assert (
        await client.app[KEY_DB].pool.fetchval(
            "SELECT COUNT(*) FROM team_agent_sessions WHERE team_id = $1",
            uuid.UUID(team_id),
        )
        == 1
    )

    async def must_not_create(_connection: asyncpg.Connection) -> RequestResourceIds:
        raise AssertionError("an existing request key must be checked before creating a resource")

    conflict = await store.execute_idempotent_request(
        team_id=team_id,
        operation="create_session",
        parent_id="",
        key="same-key",
        request_hash=canonical_request_hash({"text": "different request"}),
        create_resource=must_not_create,
    )
    assert conflict.status == "conflict"
    assert conflict.id == first.id

    async def fail_after_session_insert(connection: asyncpg.Connection) -> RequestResourceIds:
        session_id = uuid.uuid4()
        await _insert_session(
            connection,
            team_id=team_id,
            session_id=session_id,
            cluster_id=cluster_id,
            endpoint_id=endpoint_id,
        )
        raise RuntimeError("simulated resource creation failure")

    with pytest.raises(RuntimeError, match="simulated resource creation failure"):
        await store.execute_idempotent_request(
            team_id=team_id,
            operation="create_session",
            parent_id="",
            key="failed-key",
            request_hash=request_hash,
            create_resource=fail_after_session_insert,
        )
    assert (
        await client.app[KEY_DB].pool.fetchval(
            "SELECT COUNT(*) FROM team_agent_sessions WHERE team_id = $1",
            uuid.UUID(team_id),
        )
        == 1
    )
    assert (
        await client.app[KEY_DB].pool.fetchval(
            "SELECT COUNT(*) FROM team_request_keys WHERE team_id = $1 AND key = 'failed-key'",
            uuid.UUID(team_id),
        )
        == 0
    )

    async def no_resource(_connection: asyncpg.Connection) -> RequestResourceIds:
        return RequestResourceIds()

    with pytest.raises(ValueError, match="business resource"):
        await store.execute_idempotent_request(
            team_id=team_id,
            operation="create_session",
            parent_id="",
            key="empty-key",
            request_hash=request_hash,
            create_resource=no_resource,
        )


@pytest.mark.asyncio
async def test_database_rejects_cross_team_foreign_keys(client: TestClient) -> None:
    team_id, cookie = await _create_team(client)
    account_id, _token = await _create_iam(client, team_id, cookie, ["config:read"])
    second = await client.post(
        f"{PREFIX}/teams",
        json={"name": "Foreign Key Test"},
        headers=cookie_origin_headers(cookie),
    )
    second_id = (await second.json())["id"]

    with pytest.raises(asyncpg.ForeignKeyViolationError):
        await client.app[KEY_DB].pool.execute(
            "INSERT INTO team_iam_credentials("
            " team_id, id, iam_account_id, token_hash, created_at, expires_at)"
            " VALUES ($1, $2, $3, $4, $5, $6)",
            uuid.UUID(second_id),
            uuid.uuid4(),
            uuid.UUID(account_id),
            b"x" * 32,
            datetime.now(UTC),
            datetime.now(UTC) + timedelta(hours=1),
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("models", [[""], ["x" * 201], ["line\nbreak"]])
async def test_database_rejects_invalid_endpoint_models(
    client: TestClient, models: list[str]
) -> None:
    team_id, _cookie = await _create_team(client)
    now = datetime.now(UTC)
    with pytest.raises(asyncpg.CheckViolationError):
        await client.app[KEY_DB].pool.execute(
            "INSERT INTO team_llm_endpoints("
            " team_id, id, name, provider, auth_mode, protocol, base_url, models,"
            " encrypted_api_key, revision, enabled, created_at, updated_at)"
            " VALUES ($1, $2, 'Invalid Model', 'codex', 'token', 'openai_responses',"
            " 'https://llm.example.test/v1', $3, $4, 1, true, $5, $5)",
            uuid.UUID(team_id),
            uuid.uuid4(),
            models,
            b"encrypted-test-value",
            now,
        )


@pytest.mark.asyncio
async def test_all_tenant_resource_references_use_composite_foreign_keys(
    client: TestClient,
) -> None:
    rows = await client.app[KEY_DB].pool.fetch(
        "SELECT conrelid::regclass::text AS table_name, pg_get_constraintdef(oid) AS definition"
        " FROM pg_constraint WHERE contype = 'f' AND connamespace = 'public'::regnamespace"
        " AND conrelid::regclass::text LIKE 'team_%'"
    )
    definitions = {(row["table_name"], row["definition"]) for row in rows}
    expected = {
        ("team_iam_credentials", "team_id, iam_account_id"),
        ("team_image_uploads", "team_id, image_id"),
        ("team_runtime_clusters", "team_id, shared_volume_id"),
        ("team_runtime_instances", "team_id, cluster_id"),
        ("team_agent_sessions", "team_id, cluster_id"),
        (
            "team_agent_sessions",
            "team_id, cluster_id, home_instance_id",
        ),
        (
            "team_agent_sessions",
            "team_id, cluster_id, owner_instance_id",
        ),
        ("team_agent_sessions", "team_id, endpoint_id"),
        ("team_agent_sessions", "team_id, active_task_id"),
        ("team_agent_tasks", "team_id, session_id"),
        ("team_agent_tasks", "team_id, instance_id"),
        ("team_task_answers", "team_id, task_id"),
        ("team_request_keys", "team_id, session_id"),
        ("team_request_keys", "team_id, task_id"),
        ("team_request_keys", "team_id, answer_id"),
        ("team_scale_operations", "team_id, cluster_id"),
    }
    for table_name, column_names in expected:
        assert any(
            table == table_name and definition.startswith(f"FOREIGN KEY ({column_names}")
            for table, definition in definitions
        ), (table_name, column_names)
