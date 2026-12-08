"""Enterprise session queue, admission, ownership, and deadline tests."""

from __future__ import annotations

import asyncio
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest
from aiohttp.test_utils import TestClient

from conductor_service.enterprise_scheduler import EnterpriseScheduler
from conductor_service.keys import KEY_DB, KEY_ENTERPRISE_SCHEDULER


@dataclass(frozen=True)
class SchedulerContext:
    enterprise_id: uuid.UUID
    cluster_id: uuid.UUID
    endpoint_id: uuid.UUID
    instance_ids: tuple[uuid.UUID, ...]


async def _create_context(
    client: TestClient, *, instance_count: int, capacity: int
) -> SchedulerContext:
    database = client.app[KEY_DB]
    enterprise_id = uuid.uuid4()
    user_id = str(uuid.uuid4())
    image_id = uuid.uuid4()
    endpoint_id = uuid.uuid4()
    cluster_id = uuid.uuid4()
    now = datetime.now(UTC)
    await database.pool.execute(
        "INSERT INTO users(id, email, password_salt, password_hash, created_at)"
        " VALUES ($1, $2, $3, $4, $5)",
        user_id,
        f"{user_id}@example.test",
        b"salt",
        b"hash",
        now.isoformat(),
    )
    await database.pool.execute(
        "INSERT INTO enterprises(id, name, owner_user_id, created_at) VALUES ($1, $2, $3, $4)",
        enterprise_id,
        "Scheduler Test",
        user_id,
        now,
    )
    await database.pool.execute(
        "INSERT INTO enterprise_images("
        " id, enterprise_id, base_image_id, name, reference, architecture,"
        " runtime_contract_version, podium_version, baton_version, provider_versions,"
        " enabled, created_at)"
        " VALUES ($1, NULL, NULL, 'Official', $2, 'amd64', 1, '1.0', '1.0', $3, true, $4)",
        image_id,
        f"registry.example.test/runtime@sha256:{image_id.hex}",
        json.dumps({"codex": "1.0", "opencode": "1.0"}),
        now,
    )
    await database.pool.execute(
        "INSERT INTO enterprise_llm_endpoints("
        " enterprise_id, id, name, provider, auth_mode, protocol, base_url, models,"
        " encrypted_api_key, revision, enabled, created_at, updated_at)"
        " VALUES ($1, $2, 'Endpoint', 'codex', 'token', 'openai_responses',"
        " 'https://llm.example.test/v1', ARRAY['model-a'], $3, 1, true, $4, $4)",
        enterprise_id,
        endpoint_id,
        b"encrypted-test-value",
        now,
    )
    await database.pool.execute(
        "INSERT INTO enterprise_runtime_clusters("
        " enterprise_id, id, image_id, replicas, desired_replicas, max_baton_processes,"
        " state_storage, state, created_at, updated_at)"
        " VALUES ($1, $2, $3, $4, $4, $5, $6, 'ready', $7, $7)",
        enterprise_id,
        cluster_id,
        image_id,
        instance_count,
        capacity,
        json.dumps({"mode": "enterprise_shared"}),
        now,
    )
    instance_ids = tuple(uuid.uuid4() for _ in range(instance_count))
    await database.pool.executemany(
        "INSERT INTO enterprise_runtime_instances("
        " enterprise_id, id, cluster_id, ordinal, admission_state, boot_id, pod_uid, state,"
        " first_ready_at, observed_admitted_turns, observed_at, created_at, updated_at)"
        " VALUES ($1, $2, $3, $4, 'active', $5, $6, 'ready', $7, 0, $7, $7, $7)",
        [
            (
                enterprise_id,
                instance_id,
                cluster_id,
                ordinal,
                uuid.uuid4(),
                f"pod-{ordinal}",
                now,
            )
            for ordinal, instance_id in enumerate(instance_ids)
        ],
    )
    return SchedulerContext(enterprise_id, cluster_id, endpoint_id, instance_ids)


async def _create_session(
    client: TestClient,
    context: SchedulerContext,
    *,
    home_instance_id: uuid.UUID | None = None,
) -> uuid.UUID:
    session_id = uuid.uuid4()
    now = datetime.now(UTC)
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO enterprise_agent_sessions("
        " enterprise_id, id, cluster_id, home_instance_id, provider, model, endpoint_id,"
        " endpoint_revision, endpoint_snapshot, encrypted_api_key, workspace,"
        " created_at, updated_at)"
        " VALUES ($1, $2, $3, $4, 'codex', 'model-a', $5, 1, $6, $7, $8, $9, $9)",
        context.enterprise_id,
        session_id,
        context.cluster_id,
        home_instance_id,
        context.endpoint_id,
        json.dumps({"endpoint_id": str(context.endpoint_id), "revision": 1}),
        b"encrypted-test-value",
        json.dumps({"kind": "private"}),
        now,
    )
    return session_id


async def _enqueue(
    scheduler: EnterpriseScheduler,
    context: SchedulerContext,
    session_id: uuid.UUID,
    *,
    deadline_at: datetime,
) -> tuple[uuid.UUID, int]:
    task_id = uuid.uuid4()
    queued = await scheduler.enqueue_task(
        enterprise_id=str(context.enterprise_id),
        session_id=str(session_id),
        task_id=str(task_id),
        created_by_kind="iam",
        created_by_id=str(uuid.uuid4()),
        request_body={"text": str(task_id)},
        request_hash=task_id.bytes + task_id.bytes,
        deadline_at=deadline_at,
        now=datetime.now(UTC),
    )
    assert queued is not None
    return task_id, queued.session_seq


@pytest.mark.asyncio
async def test_session_fifo_and_ready_ticket_fairness(client: TestClient) -> None:
    context = await _create_context(client, instance_count=1, capacity=1)
    scheduler = client.app[KEY_ENTERPRISE_SCHEDULER]
    first_session = await _create_session(client, context)
    second_session = await _create_session(client, context)
    deadline = datetime.now(UTC) + timedelta(hours=1)

    first_task, first_seq = await _enqueue(scheduler, context, first_session, deadline_at=deadline)
    third_task, third_seq = await _enqueue(scheduler, context, first_session, deadline_at=deadline)
    second_task, _second_seq = await _enqueue(
        scheduler, context, second_session, deadline_at=deadline
    )
    assert (first_seq, third_seq) == (1, 2)

    first = await scheduler.reserve_ready_turns(str(context.enterprise_id), datetime.now(UTC))
    assert [item.task_id for item in first] == [str(first_task)]
    assert not await scheduler.finish_reserved_task(
        enterprise_id=str(context.enterprise_id),
        task_id=str(first_task),
        instance_id=first[0].instance_id,
        boot_id=str(uuid.uuid4()),
        owner_epoch=first[0].owner_epoch,
        state="completed",
        now=datetime.now(UTC),
    )
    assert await scheduler.finish_reserved_task(
        enterprise_id=str(context.enterprise_id),
        task_id=str(first_task),
        instance_id=first[0].instance_id,
        boot_id=first[0].boot_id,
        owner_epoch=first[0].owner_epoch,
        state="completed",
        now=datetime.now(UTC),
    )

    tickets = await client.app[KEY_DB].pool.fetch(
        "SELECT id, ready_ticket FROM enterprise_agent_sessions WHERE id = ANY($1::uuid[])",
        [first_session, second_session],
    )
    ticket_by_session = {row["id"]: row["ready_ticket"] for row in tickets}
    assert ticket_by_session[second_session] < ticket_by_session[first_session]

    second = await scheduler.reserve_ready_turns(str(context.enterprise_id), datetime.now(UTC))
    assert [item.task_id for item in second] == [str(second_task)]
    assert await scheduler.finish_reserved_task(
        enterprise_id=str(context.enterprise_id),
        task_id=str(second_task),
        instance_id=second[0].instance_id,
        boot_id=second[0].boot_id,
        owner_epoch=second[0].owner_epoch,
        state="completed",
        now=datetime.now(UTC),
    )
    third = await scheduler.reserve_ready_turns(str(context.enterprise_id), datetime.now(UTC))
    assert [item.task_id for item in third] == [str(third_task)]


@pytest.mark.asyncio
async def test_concurrent_enqueues_assign_one_sequence_per_session(client: TestClient) -> None:
    context = await _create_context(client, instance_count=1, capacity=10)
    scheduler = client.app[KEY_ENTERPRISE_SCHEDULER]
    session_id = await _create_session(client, context)
    deadline = datetime.now(UTC) + timedelta(hours=1)
    queued = await asyncio.gather(
        *(_enqueue(scheduler, context, session_id, deadline_at=deadline) for _ in range(20))
    )
    assert sorted(sequence for _task_id, sequence in queued) == list(range(1, 21))
    session = await client.app[KEY_DB].pool.fetchrow(
        "SELECT next_seq, ready_ticket FROM enterprise_agent_sessions WHERE id = $1", session_id
    )
    assert session["next_seq"] == 21
    assert session["ready_ticket"] is not None


@pytest.mark.asyncio
async def test_full_home_instance_does_not_move_session_or_stop_other_sessions(
    client: TestClient,
) -> None:
    context = await _create_context(client, instance_count=2, capacity=1)
    scheduler = client.app[KEY_ENTERPRISE_SCHEDULER]
    deadline = datetime.now(UTC) + timedelta(hours=1)
    filling_session = await _create_session(client, context)
    filling_task, _ = await _enqueue(scheduler, context, filling_session, deadline_at=deadline)
    filling = await scheduler.reserve_ready_turns(
        str(context.enterprise_id), datetime.now(UTC), limit=1
    )
    assert filling[0].task_id == str(filling_task)
    assert filling[0].instance_id == str(context.instance_ids[0])

    fixed_session = await _create_session(client, context, home_instance_id=context.instance_ids[0])
    free_session = await _create_session(client, context)
    fixed_task, _ = await _enqueue(scheduler, context, fixed_session, deadline_at=deadline)
    free_task, _ = await _enqueue(scheduler, context, free_session, deadline_at=deadline)

    reservations = await scheduler.reserve_ready_turns(
        str(context.enterprise_id), datetime.now(UTC)
    )
    assert [item.task_id for item in reservations] == [str(free_task)]
    assert reservations[0].instance_id == str(context.instance_ids[1])
    fixed = await client.app[KEY_DB].pool.fetchrow(
        "SELECT home_instance_id, active_task_id, ready_ticket"
        " FROM enterprise_agent_sessions WHERE id = $1",
        fixed_session,
    )
    assert fixed["home_instance_id"] == context.instance_ids[0]
    assert fixed["active_task_id"] is None
    assert fixed["ready_ticket"] is not None
    assert (
        await client.app[KEY_DB].pool.fetchval(
            "SELECT state FROM enterprise_agent_tasks WHERE id = $1", fixed_task
        )
        == "queued"
    )


@pytest.mark.asyncio
async def test_deadline_scan_expires_queue_and_keeps_admitted_capacity(
    client: TestClient,
) -> None:
    context = await _create_context(client, instance_count=1, capacity=1)
    scheduler = client.app[KEY_ENTERPRISE_SCHEDULER]
    queued_session = await _create_session(client, context)
    active_session = await _create_session(client, context)
    now = datetime.now(UTC)
    expired_task, _ = await _enqueue(
        scheduler, context, queued_session, deadline_at=now - timedelta(seconds=1)
    )
    valid_task, _ = await _enqueue(
        scheduler, context, queued_session, deadline_at=now + timedelta(hours=1)
    )
    active_task, _ = await _enqueue(
        scheduler, context, active_session, deadline_at=now + timedelta(hours=1)
    )

    scan = await scheduler.scan_deadlines(str(context.enterprise_id), now)
    assert scan.timed_out_task_ids == (str(expired_task),)
    expired = await client.app[KEY_DB].pool.fetchrow(
        "SELECT state, admitted, processes_reaped, error_code"
        " FROM enterprise_agent_tasks WHERE id = $1",
        expired_task,
    )
    assert tuple(expired) == ("timed_out", False, True, "deadline_exceeded")

    reservations = await scheduler.reserve_ready_turns(str(context.enterprise_id), now)
    assert [item.task_id for item in reservations] == [str(active_task)]
    later = now + timedelta(seconds=2)
    await client.app[KEY_DB].pool.execute(
        "UPDATE enterprise_agent_tasks SET deadline_at = $2 WHERE id = $1",
        active_task,
        now - timedelta(seconds=1),
    )
    scan = await scheduler.scan_deadlines(str(context.enterprise_id), later)
    assert scan.cancellation_task_ids == (str(active_task),)
    active = await client.app[KEY_DB].pool.fetchrow(
        "SELECT state, admitted, terminal_target, error_code"
        " FROM enterprise_agent_tasks WHERE id = $1",
        active_task,
    )
    assert tuple(active) == ("cancelling", True, "timed_out", "deadline_exceeded")
    valid = await client.app[KEY_DB].pool.fetchrow(
        "SELECT state FROM enterprise_agent_tasks WHERE id = $1", valid_task
    )
    assert valid["state"] == "queued"


@pytest.mark.asyncio
async def test_five_instances_reserve_fifty_turns_once_across_schedulers(
    client: TestClient,
) -> None:
    context = await _create_context(client, instance_count=5, capacity=10)
    deadline = datetime.now(UTC) + timedelta(hours=1)
    sessions = [await _create_session(client, context) for _ in range(51)]
    scheduler = client.app[KEY_ENTERPRISE_SCHEDULER]
    tasks = await asyncio.gather(
        *(_enqueue(scheduler, context, session_id, deadline_at=deadline) for session_id in sessions)
    )
    task_ids = {str(task_id) for task_id, _sequence in tasks}
    schedulers = [EnterpriseScheduler(client.app[KEY_DB]) for _ in range(4)]
    reservation_groups = await asyncio.gather(
        *(
            item.reserve_ready_turns(str(context.enterprise_id), datetime.now(UTC))
            for item in schedulers
        )
    )
    reservations = [reservation for group in reservation_groups for reservation in group]
    assert len(reservations) == 50
    assert len({item.task_id for item in reservations}) == 50
    assert {item.task_id for item in reservations} < task_ids

    counts = await client.app[KEY_DB].pool.fetch(
        "SELECT instance_id, COUNT(*) AS reserved"
        " FROM enterprise_agent_tasks WHERE enterprise_id = $1 AND admitted"
        " GROUP BY instance_id ORDER BY instance_id",
        context.enterprise_id,
    )
    assert sorted(int(row["reserved"]) for row in counts) == [10, 10, 10, 10, 10]
    assert (
        await client.app[KEY_DB].pool.fetchval(
            "SELECT COUNT(*) FROM enterprise_agent_tasks"
            " WHERE enterprise_id = $1 AND state = 'queued'",
            context.enterprise_id,
        )
        == 1
    )
