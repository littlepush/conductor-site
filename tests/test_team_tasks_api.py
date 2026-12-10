"""Public team session and task API tests."""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import UTC, datetime

import pytest
from aiohttp.test_utils import TestClient
from tests.helpers import bearer_headers, cookie_origin_headers, register_user

from conductor_service.config import Config
from conductor_service.keys import KEY_DB, KEY_TEAM_TASKS

PREFIX = "/api/conductor/team/v1"


async def _team(client: TestClient, name: str = "Task Company") -> tuple[str, str]:
    status, user, cookie = await register_user(client, email=f"{uuid.uuid4().hex}@example.com")
    assert status == 201 and cookie is not None
    response = await client.post(
        f"{PREFIX}/teams",
        json={"name": name},
        headers=cookie_origin_headers(cookie),
    )
    assert response.status == 201, await response.text()
    return (await response.json())["id"], cookie


async def _iam_token(client: TestClient, team_id: str, cookie: str, permissions: list[str]) -> str:
    response = await client.post(
        f"{PREFIX}/teams/{team_id}/iam-accounts",
        json={"name": "Business API", "permissions": permissions},
        headers=cookie_origin_headers(cookie),
    )
    assert response.status == 201, await response.text()
    account_id = (await response.json())["id"]
    response = await client.post(
        f"{PREFIX}/teams/{team_id}/iam-accounts/{account_id}/credentials",
        json={"ttl_seconds": 3600},
        headers=cookie_origin_headers(cookie),
    )
    assert response.status == 201, await response.text()
    return (await response.json())["token"]


async def _runtime_and_endpoint(client: TestClient, team_id: str, cookie: str) -> tuple[str, str]:
    response = await client.post(
        f"{PREFIX}/teams/{team_id}/llm-endpoints",
        json={
            "name": "Task Endpoint",
            "provider": "codex",
            "auth_mode": "token",
            "protocol": "openai_responses",
            "base_url": "https://llm.example.test/v1",
            "models": ["model-a"],
            "api_key": "task-api-test-key",
        },
        headers=cookie_origin_headers(cookie),
    )
    assert response.status == 201, await response.text()
    endpoint_id = (await response.json())["id"]
    image_id = uuid.uuid4()
    cluster_id = uuid.uuid4()
    now = datetime.now(UTC)
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO team_images("
        " id, team_id, base_image_id, name, reference, architecture,"
        " runtime_contract_version, podium_version, baton_version, provider_versions,"
        " enabled, created_at)"
        " VALUES ($1, NULL, NULL, 'Official', $2, 'amd64', 1, '1.0', '1.0',"
        " $3, true, $4)",
        image_id,
        f"registry.example.test/runtime@sha256:{image_id.hex:0<64}",
        json.dumps({"codex": "1.0"}),
        now,
    )
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO team_runtime_clusters("
        " team_id, id, image_id, replicas, desired_replicas, max_baton_processes,"
        " state_storage, state, created_at, updated_at)"
        " VALUES ($1, $2, $3, 1, 1, 10, $4, 'ready', $5, $5)",
        uuid.UUID(team_id),
        cluster_id,
        image_id,
        json.dumps({"mode": "team_shared"}),
        now,
    )
    return endpoint_id, str(cluster_id)


async def _create_session(
    client: TestClient,
    team_id: str,
    token: str,
    endpoint_id: str,
    *,
    key: str = "session-key",
    text: str = "first task",
):
    return await client.post(
        f"{PREFIX}/teams/{team_id}/sessions",
        json={
            "llm_endpoint_id": endpoint_id,
            "model": "model-a",
            "first_task": {"text": text},
        },
        headers={**bearer_headers(token), "Idempotency-Key": key},
    )


async def _release_team_lock_after_requests(client: TestClient, team_id: str, *requests):
    async with client.app[KEY_DB].pool.acquire() as connection, connection.transaction():
        await connection.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))",
            team_id,
        )
        tasks = [asyncio.create_task(request) for request in requests]
        await asyncio.sleep(0.1)
    return await asyncio.gather(*tasks)


@pytest.mark.asyncio
async def test_iam_creates_two_turns_and_reads_team_task_history(
    client: TestClient,
) -> None:
    team_id, cookie = await _team(client)
    endpoint_id, _cluster_id = await _runtime_and_endpoint(client, team_id, cookie)
    token = await _iam_token(
        client,
        team_id,
        cookie,
        ["tasks:create", "tasks:read", "tasks:cancel", "tasks:answer"],
    )
    first = await _create_session(client, team_id, token, endpoint_id)
    assert first.status == 202, await first.text()
    created = await first.json()
    session_id = created["session"]["id"]
    first_task_id = created["task"]["id"]
    assert created["session"]["queued_tasks"] == 1
    assert created["task"]["state"] == "queued"
    assert created["task"]["queue_reason"] == "home_unavailable"
    assert created["task"]["created_by"]["kind"] == "iam"

    replay = await _create_session(client, team_id, token, endpoint_id)
    assert replay.status == 202
    replayed = await replay.json()
    assert replayed["session"]["id"] == session_id
    assert replayed["task"]["id"] == first_task_id

    second = await client.post(
        f"{PREFIX}/teams/{team_id}/sessions/{session_id}/tasks",
        json={"text": "second task", "timeout_seconds": 600},
        headers={**bearer_headers(token), "Idempotency-Key": "second-turn"},
    )
    assert second.status == 202, await second.text()
    second_task = await second.json()
    assert second_task["session_seq"] == 2
    assert second_task["queue_reason"] == "session_busy"

    listed = await client.get(f"{PREFIX}/teams/{team_id}/tasks", headers=bearer_headers(token))
    assert listed.status == 200
    team_tasks = await listed.json()
    assert team_tasks["total"] == 2
    assert [item["session_seq"] for item in team_tasks["items"]] == [2, 1]
    assert all(item["response"] is None and item["waiting"] is None for item in team_tasks["items"])

    session_tasks = await client.get(
        f"{PREFIX}/teams/{team_id}/sessions/{session_id}/tasks",
        headers=bearer_headers(token),
    )
    assert [item["session_seq"] for item in (await session_tasks.json())["items"]] == [1, 2]

    now = datetime.now(UTC)
    await client.app[KEY_DB].pool.execute(
        "UPDATE team_agent_tasks SET state = 'completed', response = 'finished result',"
        " processes_reaped = true, finished_at = $3, updated_at = $3"
        " WHERE team_id = $1 AND id = $2",
        uuid.UUID(team_id),
        uuid.UUID(first_task_id),
        now,
    )
    detail = await client.get(
        f"{PREFIX}/teams/{team_id}/tasks/{first_task_id}",
        headers=bearer_headers(token),
    )
    detail_body = await detail.json()
    assert detail_body["response"] == "finished result"
    assert detail_body["observation"] == "finished"

    cancelled = await client.post(
        f"{PREFIX}/teams/{team_id}/tasks/{second_task['id']}/cancel",
        json={},
        headers=bearer_headers(token),
    )
    assert cancelled.status == 200, await cancelled.text()
    assert (await cancelled.json())["state"] == "cancelled"


@pytest.mark.asyncio
async def test_concurrent_same_keys_replay_after_queue_reaches_limit(client: TestClient) -> None:
    team_id, cookie = await _team(client)
    endpoint_id, _cluster_id = await _runtime_and_endpoint(client, team_id, cookie)
    token = await _iam_token(client, team_id, cookie, ["tasks:create"])
    client.app[KEY_TEAM_TASKS]._max_queued_tasks = 1

    first, replay = await _release_team_lock_after_requests(
        client,
        team_id,
        _create_session(client, team_id, token, endpoint_id, key="concurrent-session"),
        _create_session(client, team_id, token, endpoint_id, key="concurrent-session"),
    )
    assert [first.status, replay.status] == [202, 202]
    first_body, replay_body = await asyncio.gather(first.json(), replay.json())
    assert first_body["session"]["id"] == replay_body["session"]["id"]
    assert first_body["task"]["id"] == replay_body["task"]["id"]

    session_id = first_body["session"]["id"]
    client.app[KEY_TEAM_TASKS]._max_queued_tasks = 2

    async def add_task():
        return await client.post(
            f"{PREFIX}/teams/{team_id}/sessions/{session_id}/tasks",
            json={"text": "same second turn"},
            headers={**bearer_headers(token), "Idempotency-Key": "concurrent-task"},
        )

    second, second_replay = await _release_team_lock_after_requests(
        client,
        team_id,
        add_task(),
        add_task(),
    )
    assert [second.status, second_replay.status] == [202, 202]
    second_body, second_replay_body = await asyncio.gather(second.json(), second_replay.json())
    assert second_body["id"] == second_replay_body["id"]
    assert second_body["session_seq"] == 2
    assert (
        await client.app[KEY_DB].pool.fetchval(
            "SELECT COUNT(*) FROM team_agent_tasks WHERE team_id = $1",
            uuid.UUID(team_id),
        )
        == 2
    )


@pytest.mark.asyncio
async def test_waiting_answer_checks_revision_options_and_idempotency(client: TestClient) -> None:
    team_id, cookie = await _team(client)
    endpoint_id, _cluster_id = await _runtime_and_endpoint(client, team_id, cookie)
    token = await _iam_token(
        client, team_id, cookie, ["tasks:create", "tasks:read", "tasks:answer"]
    )
    response = await _create_session(client, team_id, token, endpoint_id)
    task_id = (await response.json())["task"]["id"]
    waiting_token = str(uuid.uuid4())
    waiting = {
        "token": waiting_token,
        "podium_waiting_revision": waiting_token,
        "kind": "permission",
        "title": "Run command",
        "description": "Allow the command?",
        "options": ["Allow", "Deny"],
        "questions": [],
        "job_id": "private-job-id",
    }
    await client.app[KEY_DB].pool.execute(
        "UPDATE team_agent_tasks SET state = 'waiting_input', admitted = true,"
        " waiting = $3, updated_at = $4 WHERE team_id = $1 AND id = $2",
        uuid.UUID(team_id),
        uuid.UUID(task_id),
        json.dumps(waiting),
        datetime.now(UTC),
    )

    detail = await client.get(
        f"{PREFIX}/teams/{team_id}/tasks/{task_id}", headers=bearer_headers(token)
    )
    public_waiting = (await detail.json())["waiting"]
    assert public_waiting["token"] == waiting_token
    assert "podium_waiting_revision" not in public_waiting
    assert "job_id" not in public_waiting

    free_text = await client.post(
        f"{PREFIX}/teams/{team_id}/tasks/{task_id}/answers",
        json={"waiting_token": waiting_token, "answer": {"text": "allow it"}},
        headers={**bearer_headers(token), "Idempotency-Key": "answer-text"},
    )
    assert free_text.status == 400
    wrong_option = await client.post(
        f"{PREFIX}/teams/{team_id}/tasks/{task_id}/answers",
        json={"waiting_token": waiting_token, "answer": {"choice": "Always"}},
        headers={**bearer_headers(token), "Idempotency-Key": "answer-wrong"},
    )
    assert wrong_option.status == 400

    headers = {**bearer_headers(token), "Idempotency-Key": "answer-valid"}
    valid = await client.post(
        f"{PREFIX}/teams/{team_id}/tasks/{task_id}/answers",
        json={"waiting_token": waiting_token, "answer": {"choice": "Allow"}},
        headers=headers,
    )
    assert valid.status == 202, await valid.text()
    await client.app[KEY_DB].pool.execute(
        "UPDATE team_agent_tasks SET state = 'running', waiting = NULL, updated_at = $3"
        " WHERE team_id = $1 AND id = $2",
        uuid.UUID(team_id),
        uuid.UUID(task_id),
        datetime.now(UTC),
    )
    replay = await client.post(
        f"{PREFIX}/teams/{team_id}/tasks/{task_id}/answers",
        json={"waiting_token": waiting_token, "answer": {"choice": "Allow"}},
        headers=headers,
    )
    assert replay.status == 202
    assert (
        await client.app[KEY_DB].pool.fetchval(
            "SELECT COUNT(*) FROM team_task_answers WHERE task_id = $1",
            uuid.UUID(task_id),
        )
        == 1
    )

    stale = await client.post(
        f"{PREFIX}/teams/{team_id}/tasks/{task_id}/answers",
        json={"waiting_token": str(uuid.uuid4()), "answer": {"choice": "Allow"}},
        headers={**bearer_headers(token), "Idempotency-Key": "answer-stale"},
    )
    assert stale.status == 409
    assert (await stale.json())["error"]["code"] == "not_waiting"


@pytest.mark.asyncio
async def test_task_permissions_cross_team_ids_and_queue_limit(client: TestClient) -> None:
    team_id, cookie = await _team(client)
    endpoint_id, _cluster_id = await _runtime_and_endpoint(client, team_id, cookie)
    read_token = await _iam_token(client, team_id, cookie, ["tasks:read"])
    forbidden = await _create_session(client, team_id, read_token, endpoint_id)
    assert forbidden.status == 403

    create_token = await _iam_token(client, team_id, cookie, ["tasks:create"])
    client.app[KEY_TEAM_TASKS]._max_queued_tasks = 1
    first = await _create_session(client, team_id, create_token, endpoint_id)
    assert first.status == 202
    full = await _create_session(
        client,
        team_id,
        create_token,
        endpoint_id,
        key="another-session",
        text="another task",
    )
    assert full.status == 429
    assert full.headers["Retry-After"] == "1"
    assert (await full.json())["error"]["code"] == "queue_full"

    second_id, second_cookie = await _team(client, "Other Company")
    second_endpoint_id, _second_cluster_id = await _runtime_and_endpoint(
        client, second_id, second_cookie
    )
    second_token = await _iam_token(client, second_id, second_cookie, ["tasks:create"])
    first_session_id = (await first.json())["session"]["id"]
    cross = await client.post(
        f"{PREFIX}/teams/{second_id}/sessions/{first_session_id}/tasks",
        json={"text": "cross team"},
        headers={**bearer_headers(second_token), "Idempotency-Key": "cross"},
    )
    assert cross.status == 404
    assert second_endpoint_id


def test_config_has_default_team_queue_limit(service_config: Config) -> None:
    assert service_config.team_max_queued_tasks == 10_000
