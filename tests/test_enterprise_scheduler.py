"""Enterprise session queue, admission, ownership, and deadline tests."""

from __future__ import annotations

import asyncio
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from conductor_service.config import Config
from conductor_service.db import Database
from conductor_service.enterprise_delivery import (
    EnterpriseDelivery,
    ManagedApiError,
    ManagedInstanceConnection,
    ManagedPodiumClient,
    PendingAnswer,
)
from conductor_service.enterprise_resources import ResourceReconcileError
from conductor_service.enterprise_scheduler import (
    EnterpriseScheduler,
    RuntimeOperation,
    SessionStateUnavailableError,
)
from conductor_service.enterprise_security import EndpointCipher
from conductor_service.keys import (
    KEY_CONFIG,
    KEY_DB,
    KEY_ENTERPRISE_SCHEDULER,
    KEY_ENTERPRISE_STORE,
)
from conductor_service.server import create_app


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
    owner_instance_id: uuid.UUID | None = None,
    owner_boot_id: uuid.UUID | None = None,
    checkpoint_generation: uuid.UUID | None = None,
    checkpoint_manifest_sha256: str | None = None,
) -> uuid.UUID:
    session_id = uuid.uuid4()
    now = datetime.now(UTC)
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO enterprise_agent_sessions("
        " enterprise_id, id, cluster_id, home_instance_id, owner_instance_id, owner_boot_id,"
        " checkpoint_generation, checkpoint_manifest_sha256, provider, model, endpoint_id,"
        " endpoint_revision, endpoint_snapshot, encrypted_api_key, workspace,"
        " created_at, updated_at)"
        " VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'codex', 'model-a', $9, 1, $10, $11,"
        " $12, $13, $13)",
        context.enterprise_id,
        session_id,
        context.cluster_id,
        home_instance_id,
        owner_instance_id,
        owner_boot_id,
        checkpoint_generation,
        checkpoint_manifest_sha256,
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


async def _accept_task(
    database: Database,
    task_id: uuid.UUID,
    *,
    boot_id: str,
    ever_spawned: bool = False,
) -> None:
    await database.pool.execute(
        "UPDATE enterprise_agent_tasks"
        " SET state = 'accepted', accepted_boot_id = $2, ever_spawned = $3"
        " WHERE id = $1",
        task_id,
        uuid.UUID(boot_id),
        ever_spawned,
    )


async def _insert_execution_history(
    database: Database, context: SchedulerContext, session_id: uuid.UUID
) -> None:
    task_id = uuid.uuid4()
    now = datetime.now(UTC)
    await database.pool.execute(
        "INSERT INTO enterprise_agent_tasks("
        " enterprise_id, id, session_id, session_seq, created_by_kind, created_by_id,"
        " request_body, request_hash, state, ever_spawned, processes_reaped, deadline_at,"
        " created_at, updated_at, finished_at)"
        " VALUES ($1, $2, $3, 1, 'iam', $4, $5, $6, 'completed', true, true, $7, $7, $7, $7)",
        context.enterprise_id,
        task_id,
        session_id,
        str(uuid.uuid4()),
        json.dumps({"text": "completed"}),
        task_id.bytes + task_id.bytes,
        now,
    )
    await database.pool.execute(
        "UPDATE enterprise_agent_sessions SET next_seq = 2 WHERE id = $1", session_id
    )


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
    await _accept_task(client.app[KEY_DB], first_task, boot_id=first[0].boot_id)
    assert not await scheduler.finish_confirmed_task(
        enterprise_id=str(context.enterprise_id),
        task_id=str(first_task),
        instance_id=first[0].instance_id,
        boot_id=str(uuid.uuid4()),
        owner_epoch=first[0].owner_epoch,
        state="completed",
        processes_reaped=True,
        now=datetime.now(UTC),
    )
    assert await scheduler.finish_confirmed_task(
        enterprise_id=str(context.enterprise_id),
        task_id=str(first_task),
        instance_id=first[0].instance_id,
        boot_id=first[0].boot_id,
        owner_epoch=first[0].owner_epoch,
        state="completed",
        processes_reaped=True,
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
    await _accept_task(client.app[KEY_DB], second_task, boot_id=second[0].boot_id)
    assert await scheduler.finish_confirmed_task(
        enterprise_id=str(context.enterprise_id),
        task_id=str(second_task),
        instance_id=second[0].instance_id,
        boot_id=second[0].boot_id,
        owner_epoch=second[0].owner_epoch,
        state="completed",
        processes_reaped=True,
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
async def test_owner_transfer_requires_checkpoint_and_confirmed_old_boot(
    client: TestClient,
) -> None:
    context = await _create_context(client, instance_count=2, capacity=10)
    database = client.app[KEY_DB]
    scheduler = client.app[KEY_ENTERPRISE_SCHEDULER]
    boots = {
        row["id"]: row["boot_id"]
        for row in await database.pool.fetch(
            "SELECT id, boot_id FROM enterprise_runtime_instances WHERE cluster_id = $1",
            context.cluster_id,
        )
    }
    deadline = datetime.now(UTC) + timedelta(hours=1)

    transferable = await _create_session(
        client,
        context,
        home_instance_id=context.instance_ids[0],
        owner_instance_id=context.instance_ids[0],
        owner_boot_id=boots[context.instance_ids[0]],
        checkpoint_generation=uuid.uuid4(),
        checkpoint_manifest_sha256="a" * 64,
    )
    await _insert_execution_history(database, context, transferable)
    transferable_task, _ = await _enqueue(scheduler, context, transferable, deadline_at=deadline)
    await database.pool.execute(
        "UPDATE enterprise_runtime_instances SET admission_state = 'draining' WHERE id = $1",
        context.instance_ids[0],
    )
    assert await scheduler.reserve_ready_turns(str(context.enterprise_id), datetime.now(UTC)) == []
    assert not await scheduler.confirm_session_owner_stopped(
        enterprise_id=str(context.enterprise_id),
        session_id=str(transferable),
        instance_id=str(context.instance_ids[0]),
        boot_id=str(boots[context.instance_ids[0]]),
        now=datetime.now(UTC),
    )
    assert not await scheduler.record_instance_boot_stopped(
        enterprise_id=str(context.enterprise_id),
        instance_id=str(context.instance_ids[0]),
        boot_id=str(boots[context.instance_ids[0]]),
        confirmed_at=datetime.now(UTC),
    )
    await database.pool.execute(
        "UPDATE enterprise_runtime_instances"
        " SET admission_state = 'stopped', boot_id = NULL, state = 'unavailable' WHERE id = $1",
        context.instance_ids[0],
    )
    assert await scheduler.record_instance_boot_stopped(
        enterprise_id=str(context.enterprise_id),
        instance_id=str(context.instance_ids[0]),
        boot_id=str(boots[context.instance_ids[0]]),
        confirmed_at=datetime.now(UTC),
    )
    assert await scheduler.confirm_session_owner_stopped(
        enterprise_id=str(context.enterprise_id),
        session_id=str(transferable),
        instance_id=str(context.instance_ids[0]),
        boot_id=str(boots[context.instance_ids[0]]),
        now=datetime.now(UTC),
    )
    transferred = await scheduler.reserve_ready_turns(str(context.enterprise_id), datetime.now(UTC))
    assert [item.task_id for item in transferred] == [str(transferable_task)]
    assert transferred[0].instance_id == str(context.instance_ids[1])

    missing_checkpoint = await _create_session(
        client,
        context,
        home_instance_id=context.instance_ids[0],
        owner_instance_id=context.instance_ids[0],
        owner_boot_id=boots[context.instance_ids[0]],
    )
    await _insert_execution_history(database, context, missing_checkpoint)
    missing_task, _ = await _enqueue(scheduler, context, missing_checkpoint, deadline_at=deadline)
    assert await scheduler.reserve_ready_turns(str(context.enterprise_id), datetime.now(UTC)) == []
    assert not await scheduler.confirm_session_owner_stopped(
        enterprise_id=str(context.enterprise_id),
        session_id=str(missing_checkpoint),
        instance_id=str(context.instance_ids[0]),
        boot_id=str(boots[context.instance_ids[0]]),
        now=datetime.now(UTC),
    )
    assert (
        await database.pool.fetchval(
            "SELECT state FROM enterprise_agent_tasks WHERE id = $1", missing_task
        )
        == "queued"
    )

    stopped_session = await _create_session(
        client,
        context,
        home_instance_id=context.instance_ids[0],
        owner_instance_id=context.instance_ids[0],
        owner_boot_id=boots[context.instance_ids[0]],
        checkpoint_generation=uuid.uuid4(),
        checkpoint_manifest_sha256="d" * 64,
    )
    await _insert_execution_history(database, context, stopped_session)
    stopped_task, _ = await _enqueue(scheduler, context, stopped_session, deadline_at=deadline)
    await database.pool.execute(
        "UPDATE enterprise_runtime_instances"
        " SET admission_state = 'stopped', boot_id = NULL, state = 'unavailable' WHERE id = $1",
        context.instance_ids[0],
    )
    assert await scheduler.reserve_ready_turns(str(context.enterprise_id), datetime.now(UTC)) == []
    assert await scheduler.confirm_session_owner_stopped(
        enterprise_id=str(context.enterprise_id),
        session_id=str(stopped_session),
        instance_id=str(context.instance_ids[0]),
        boot_id=str(boots[context.instance_ids[0]]),
        now=datetime.now(UTC),
    )
    stopped = await scheduler.reserve_ready_turns(str(context.enterprise_id), datetime.now(UTC))
    assert [item.task_id for item in stopped] == [str(stopped_task)]
    assert stopped[0].instance_id == str(context.instance_ids[1])

    old_boot = boots[context.instance_ids[1]]
    restarted_session = await _create_session(
        client,
        context,
        home_instance_id=context.instance_ids[1],
        owner_instance_id=context.instance_ids[1],
        owner_boot_id=old_boot,
        checkpoint_generation=uuid.uuid4(),
        checkpoint_manifest_sha256="b" * 64,
    )
    await _insert_execution_history(database, context, restarted_session)
    restarted_task, _ = await _enqueue(scheduler, context, restarted_session, deadline_at=deadline)
    new_boot = uuid.uuid4()
    await database.pool.execute(
        "UPDATE enterprise_runtime_instances SET boot_id = $2 WHERE id = $1",
        context.instance_ids[1],
        new_boot,
    )
    assert await scheduler.reserve_ready_turns(str(context.enterprise_id), datetime.now(UTC)) == []
    assert not await scheduler.confirm_session_owner_stopped(
        enterprise_id=str(context.enterprise_id),
        session_id=str(restarted_session),
        instance_id=str(context.instance_ids[1]),
        boot_id=str(old_boot),
        now=datetime.now(UTC),
    )
    assert await scheduler.record_instance_boot_stopped(
        enterprise_id=str(context.enterprise_id),
        instance_id=str(context.instance_ids[1]),
        boot_id=str(old_boot),
        confirmed_at=datetime.now(UTC),
    )
    assert await scheduler.confirm_session_owner_stopped(
        enterprise_id=str(context.enterprise_id),
        session_id=str(restarted_session),
        instance_id=str(context.instance_ids[1]),
        boot_id=str(old_boot),
        now=datetime.now(UTC),
    )
    restarted = await scheduler.reserve_ready_turns(str(context.enterprise_id), datetime.now(UTC))
    assert [item.task_id for item in restarted] == [str(restarted_task)]
    assert restarted[0].boot_id == str(new_boot)


@pytest.mark.asyncio
async def test_terminal_release_requires_acceptance_cleanup_and_checkpoint(
    client: TestClient,
) -> None:
    context = await _create_context(client, instance_count=1, capacity=1)
    database = client.app[KEY_DB]
    scheduler = client.app[KEY_ENTERPRISE_SCHEDULER]
    previous_checkpoint = uuid.uuid4()
    session_id = await _create_session(
        client,
        context,
        checkpoint_generation=previous_checkpoint,
        checkpoint_manifest_sha256="e" * 64,
    )
    task_id, _ = await _enqueue(
        scheduler,
        context,
        session_id,
        deadline_at=datetime.now(UTC) + timedelta(hours=1),
    )
    reservation = (
        await scheduler.reserve_ready_turns(str(context.enterprise_id), datetime.now(UTC))
    )[0]
    common = {
        "enterprise_id": str(context.enterprise_id),
        "task_id": str(task_id),
        "instance_id": reservation.instance_id,
        "boot_id": reservation.boot_id,
        "owner_epoch": reservation.owner_epoch,
        "state": "completed",
        "now": datetime.now(UTC),
    }
    assert not await scheduler.finish_confirmed_task(**common, processes_reaped=True)
    await _accept_task(database, task_id, boot_id=reservation.boot_id, ever_spawned=True)
    assert not await scheduler.finish_confirmed_task(**common, processes_reaped=False)
    assert not await scheduler.finish_confirmed_task(**common, processes_reaped=True)
    assert not await scheduler.finish_confirmed_task(
        **common,
        processes_reaped=True,
        checkpoint_generation=str(previous_checkpoint),
        checkpoint_manifest_sha256="e" * 64,
    )

    await database.pool.execute(
        "UPDATE enterprise_runtime_instances SET admission_state = 'draining' WHERE id = $1",
        uuid.UUID(reservation.instance_id),
    )
    checkpoint_generation = uuid.uuid4()
    assert await scheduler.finish_confirmed_task(
        **common,
        processes_reaped=True,
        checkpoint_generation=str(checkpoint_generation),
        checkpoint_manifest_sha256="c" * 64,
        checkpoint_bindings=[{"provider": "codex", "conversation": "conversation-1"}],
    )
    task = await database.pool.fetchrow(
        "SELECT state, admitted, processes_reaped FROM enterprise_agent_tasks WHERE id = $1",
        task_id,
    )
    session = await database.pool.fetchrow(
        "SELECT active_task_id, owner_instance_id, owner_boot_id,"
        " checkpoint_generation, checkpoint_manifest_sha256"
        " FROM enterprise_agent_sessions WHERE id = $1",
        session_id,
    )
    assert tuple(task) == ("completed", False, True)
    assert session["active_task_id"] is None
    assert session["owner_instance_id"] is None
    assert session["owner_boot_id"] is None
    assert session["checkpoint_generation"] == checkpoint_generation
    assert session["checkpoint_manifest_sha256"] == "c" * 64


@pytest.mark.asyncio
async def test_incomplete_releases_capacity_and_checks_previous_checkpoint(
    client: TestClient,
) -> None:
    context = await _create_context(client, instance_count=1, capacity=2)
    database = client.app[KEY_DB]
    scheduler = client.app[KEY_ENTERPRISE_SCHEDULER]
    previous_checkpoint = uuid.uuid4()
    recoverable_session = await _create_session(
        client,
        context,
        checkpoint_generation=previous_checkpoint,
        checkpoint_manifest_sha256="f" * 64,
    )
    blocked_session = await _create_session(client, context)
    deadline = datetime.now(UTC) + timedelta(hours=1)
    recoverable_task, _ = await _enqueue(
        scheduler, context, recoverable_session, deadline_at=deadline
    )
    recoverable_next, _ = await _enqueue(
        scheduler, context, recoverable_session, deadline_at=deadline
    )
    blocked_task, _ = await _enqueue(scheduler, context, blocked_session, deadline_at=deadline)
    blocked_next, _ = await _enqueue(scheduler, context, blocked_session, deadline_at=deadline)
    reservations = await scheduler.reserve_ready_turns(
        str(context.enterprise_id), datetime.now(UTC)
    )
    by_task = {item.task_id: item for item in reservations}
    assert set(by_task) == {str(recoverable_task), str(blocked_task)}

    for task_id in (recoverable_task, blocked_task):
        reservation = by_task[str(task_id)]
        await _accept_task(database, task_id, boot_id=reservation.boot_id, ever_spawned=True)
        assert await scheduler.finish_confirmed_task(
            enterprise_id=str(context.enterprise_id),
            task_id=str(task_id),
            instance_id=reservation.instance_id,
            boot_id=reservation.boot_id,
            owner_epoch=reservation.owner_epoch,
            state="incomplete",
            processes_reaped=True,
            now=datetime.now(UTC),
            error_code="runtime_restarted",
        )

    sessions = await database.pool.fetch(
        "SELECT id, active_task_id, ready_ticket, blocked_reason"
        " FROM enterprise_agent_sessions WHERE id = ANY($1::uuid[])",
        [recoverable_session, blocked_session],
    )
    by_session = {row["id"]: row for row in sessions}
    assert by_session[recoverable_session]["active_task_id"] is None
    assert by_session[recoverable_session]["ready_ticket"] is not None
    assert by_session[recoverable_session]["blocked_reason"] is None
    assert by_session[blocked_session]["active_task_id"] is None
    assert by_session[blocked_session]["ready_ticket"] is None
    assert by_session[blocked_session]["blocked_reason"] == "session_state_unavailable"
    tasks = await database.pool.fetch(
        "SELECT id, state, admitted FROM enterprise_agent_tasks WHERE id = ANY($1::uuid[])",
        [recoverable_task, recoverable_next, blocked_task, blocked_next],
    )
    task_state = {row["id"]: (row["state"], row["admitted"]) for row in tasks}
    assert task_state[recoverable_task] == ("incomplete", False)
    assert task_state[blocked_task] == ("incomplete", False)
    assert task_state[recoverable_next] == ("queued", False)
    assert task_state[blocked_next] == ("queued", False)
    blocked_next_seq = await database.pool.fetchval(
        "SELECT next_seq FROM enterprise_agent_sessions WHERE id = $1", blocked_session
    )
    with pytest.raises(SessionStateUnavailableError) as error:
        await _enqueue(scheduler, context, blocked_session, deadline_at=deadline)
    assert error.value.code == "session_state_unavailable"
    assert error.value.http_status == 409
    assert (
        await database.pool.fetchval(
            "SELECT next_seq FROM enterprise_agent_sessions WHERE id = $1", blocked_session
        )
        == blocked_next_seq
    )
    assert (
        await database.pool.fetchval(
            "SELECT COUNT(*) FROM enterprise_agent_tasks WHERE session_id = $1", blocked_session
        )
        == 2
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


@pytest.mark.asyncio
async def test_application_runs_periodic_deadline_and_admission_checks(
    service_config: Config,
) -> None:
    async with TestClient(TestServer(create_app(service_config))) as client:
        context = await _create_context(client, instance_count=1, capacity=1)
        scheduler = client.app[KEY_ENTERPRISE_SCHEDULER]
        expired_session = await _create_session(client, context)
        ready_session = await _create_session(client, context)
        now = datetime.now(UTC)
        expired_task, _ = await _enqueue(
            scheduler, context, expired_session, deadline_at=now - timedelta(seconds=1)
        )
        ready_task, _ = await _enqueue(
            scheduler, context, ready_session, deadline_at=now + timedelta(hours=1)
        )

        end_at = asyncio.get_running_loop().time() + 3
        states: dict[uuid.UUID, str] = {}
        while asyncio.get_running_loop().time() < end_at:
            rows = await client.app[KEY_DB].pool.fetch(
                "SELECT id, state FROM enterprise_agent_tasks WHERE id = ANY($1::uuid[])",
                [expired_task, ready_task],
            )
            states = {row["id"]: row["state"] for row in rows}
            if states.get(expired_task) == "timed_out" and states.get(ready_task) == "dispatching":
                break
            await asyncio.sleep(0.05)
        assert states[expired_task] == "timed_out"
        assert states[ready_task] == "dispatching"


class _ManagedClient:
    def __init__(self) -> None:
        self.operations: dict[str, RuntimeOperation] = {}
        self.put_attempts = 0
        self.cancel_attempts = 0
        self.answer_attempts = 0
        self.created_turns = 0
        self.lose_first_put_response = False
        self.lose_first_answer_response = False
        self.blocked_operation_id: str | None = None
        self.fast_operation_id: str | None = None
        self.blocked_entered = asyncio.Event()
        self.release_blocked = asyncio.Event()
        self.fast_observed = asyncio.Event()
        self.put_bodies: list[dict[str, object]] = []

    async def get_task(self, _connection, operation_id: str, _boot_id: str) -> RuntimeOperation:
        if operation_id == self.blocked_operation_id and not self.release_blocked.is_set():
            self.blocked_entered.set()
            await self.release_blocked.wait()
        if operation_id == self.fast_operation_id:
            self.fast_observed.set()
        operation = self.operations.get(operation_id)
        if operation is None:
            raise ManagedApiError(404, "not_found", "operation not found")
        return operation

    async def put_task(
        self, _connection, operation_id: str, boot_id: str, owner_epoch: int, body
    ) -> RuntimeOperation:
        self.put_attempts += 1
        self.put_bodies.append(dict(body))
        operation = self.operations.get(operation_id)
        if operation is None:
            self.created_turns += 1
            operation = RuntimeOperation(
                operation_id=operation_id,
                site_session_id=body["site_session_id"],
                session_seq=body["session_seq"],
                session_id=f"podium-session-{operation_id}",
                turn_id=f"turn-{operation_id}",
                state="accepted",
                boot_id=boot_id,
                owner_epoch=owner_epoch,
                ever_spawned=False,
                processes_reaped=False,
                phase="restoring",
                checkpoint_generation=None,
                waiting=None,
                response=None,
                error_code=None,
                error_message=None,
                updated_at=datetime.now(UTC),
            )
            self.operations[operation_id] = operation
            if self.lose_first_put_response:
                self.lose_first_put_response = False
                raise TimeoutError
        return operation

    async def cancel_task(
        self, _connection, operation_id: str, boot_id: str, reason: str
    ) -> RuntimeOperation:
        self.cancel_attempts += 1
        current = self.operations.get(operation_id)
        if current is None:
            current = RuntimeOperation(
                operation_id=operation_id,
                site_session_id=None,
                session_seq=None,
                session_id=None,
                turn_id=None,
                state="cancelled",
                boot_id=boot_id,
                owner_epoch=None,
                ever_spawned=False,
                processes_reaped=True,
                phase=None,
                checkpoint_generation=None,
                waiting=None,
                response=None,
                error_code=reason,
                error_message="cancelled",
                updated_at=datetime.now(UTC),
            )
        operation = RuntimeOperation(
            **{
                **current.__dict__,
                "state": "cancelled",
                "processes_reaped": True,
                "phase": None,
                "error_code": reason,
                "error_message": "cancelled",
                "updated_at": datetime.now(UTC),
            }
        )
        self.operations[operation_id] = operation
        return operation

    async def answer_task(
        self,
        _connection,
        operation_id: str,
        _boot_id: str,
        _owner_epoch: int,
        _body,
    ) -> RuntimeOperation:
        self.answer_attempts += 1
        current = self.operations[operation_id]
        operation = RuntimeOperation(
            **{
                **current.__dict__,
                "state": "running",
                "waiting": None,
                "phase": "executing",
                "updated_at": datetime.now(UTC),
            }
        )
        self.operations[operation_id] = operation
        if self.lose_first_answer_response:
            self.lose_first_answer_response = False
            raise TimeoutError
        return operation


async def _delivery(client: TestClient, managed_client: _ManagedClient) -> EnterpriseDelivery:
    async def resolve(_enterprise_id: str, _instance_id: str) -> ManagedInstanceConnection:
        return ManagedInstanceConnection("https://podium.example.test", "private-token")

    return EnterpriseDelivery(
        client.app[KEY_DB],
        client.app[KEY_ENTERPRISE_STORE],
        client.app[KEY_ENTERPRISE_SCHEDULER],
        managed_client,  # type: ignore[arg-type]
        resolve,
    )


async def _set_valid_session_secret(
    client: TestClient, context: SchedulerContext, session_id: uuid.UUID
) -> None:
    config = client.app[KEY_CONFIG].endpoint_encryption
    assert config is not None
    encrypted = EndpointCipher(config).encrypt(
        "enterprise-secret", str(context.enterprise_id), str(context.endpoint_id), 1
    )
    snapshot = {
        "endpoint_id": str(context.endpoint_id),
        "revision": 1,
        "provider": "codex",
        "auth_mode": "token",
        "protocol": "openai_responses",
        "base_url": "https://llm.example.test/v1",
        "model": "model-a",
    }
    await client.app[KEY_DB].pool.execute(
        "UPDATE enterprise_agent_sessions"
        " SET endpoint_snapshot = $2, encrypted_api_key = $3 WHERE id = $1",
        session_id,
        json.dumps(snapshot),
        encrypted,
    )


@pytest.mark.asyncio
async def test_instance_resolution_failure_does_not_stop_delivery_round(
    client: TestClient,
) -> None:
    context = await _create_context(client, instance_count=1, capacity=1)
    session_id = await _create_session(client, context)
    await _set_valid_session_secret(client, context, session_id)
    task_id, _ = await _enqueue(
        client.app[KEY_ENTERPRISE_SCHEDULER],
        context,
        session_id,
        deadline_at=datetime.now(UTC) + timedelta(hours=1),
    )
    await client.app[KEY_ENTERPRISE_SCHEDULER].reserve_ready_turns(
        str(context.enterprise_id), datetime.now(UTC)
    )

    async def unavailable(_enterprise_id: str, _instance_id: str) -> ManagedInstanceConnection:
        raise ResourceReconcileError(
            "resource_temporarily_unavailable", "Kubernetes is temporarily unavailable"
        )

    delivery = EnterpriseDelivery(
        client.app[KEY_DB],
        client.app[KEY_ENTERPRISE_STORE],
        client.app[KEY_ENTERPRISE_SCHEDULER],
        _ManagedClient(),  # type: ignore[arg-type]
        unavailable,
    )
    completed = {"answer_reconciliation": False, "answer_delivery": False}
    reconcile_answers = delivery._reconcile_answer_results
    pending_answers = delivery._pending_answers

    async def observe_answer_results() -> None:
        await reconcile_answers()
        completed["answer_reconciliation"] = True

    async def observe_pending_answers() -> list[PendingAnswer]:
        answers = await pending_answers()
        completed["answer_delivery"] = True
        return answers

    delivery._reconcile_answer_results = observe_answer_results  # type: ignore[method-assign]
    delivery._pending_answers = observe_pending_answers  # type: ignore[method-assign]

    await delivery.run_once(datetime.now(UTC))

    task = await delivery.get_task(str(context.enterprise_id), str(task_id))
    assert task is not None
    assert (task["state"], task["error_code"]) == (
        "runtime_unconfirmed",
        "runtime_unreachable",
    )
    assert completed == {"answer_reconciliation": True, "answer_delivery": True}


@pytest.mark.asyncio
async def test_delivery_retries_lost_response_and_releases_only_verified_terminal(
    client: TestClient,
) -> None:
    context = await _create_context(client, instance_count=1, capacity=1)
    session_id = await _create_session(client, context)
    await _set_valid_session_secret(client, context, session_id)
    task_id, _ = await _enqueue(
        client.app[KEY_ENTERPRISE_SCHEDULER],
        context,
        session_id,
        deadline_at=datetime.now(UTC) + timedelta(hours=1),
    )
    reservations = await client.app[KEY_ENTERPRISE_SCHEDULER].reserve_ready_turns(
        str(context.enterprise_id), datetime.now(UTC)
    )
    assert len(reservations) == 1

    managed = _ManagedClient()
    managed.lose_first_put_response = True
    delivery = await _delivery(client, managed)
    await delivery.run_once(datetime.now(UTC))
    uncertain = await delivery.get_task(str(context.enterprise_id), str(task_id))
    assert uncertain is not None
    assert (uncertain["state"], uncertain["admitted"]) == ("runtime_unconfirmed", True)

    await delivery.run_once(datetime.now(UTC))
    accepted = await delivery.get_task(str(context.enterprise_id), str(task_id))
    assert accepted is not None
    assert accepted["state"] == "accepted"
    assert accepted["admitted"] is True
    assert managed.put_attempts == 2
    assert managed.created_turns == 1
    assert managed.put_bodies[0]["workspace_kind"] == "private"
    assert managed.put_bodies[0]["workdir"] == f"/data/sessions/{session_id}/workspace"

    generation = uuid.uuid4()
    current = managed.operations[str(task_id)]
    managed.operations[str(task_id)] = RuntimeOperation(
        **{
            **current.__dict__,
            "state": "completed",
            "ever_spawned": True,
            "processes_reaped": True,
            "phase": None,
            "checkpoint_generation": str(generation),
            "response": "done",
            "updated_at": datetime.now(UTC),
        }
    )
    await delivery.run_once(datetime.now(UTC))
    unverified = await delivery.get_task(str(context.enterprise_id), str(task_id))
    assert unverified is not None
    assert (unverified["state"], unverified["admitted"]) == (
        "runtime_unconfirmed",
        True,
    )

    await client.app[KEY_DB].pool.execute(
        "UPDATE enterprise_agent_sessions"
        " SET checkpoint_generation = $2, checkpoint_manifest_sha256 = $3,"
        " checkpoint_bindings = '[]'::jsonb WHERE id = $1",
        session_id,
        generation,
        "a" * 64,
    )
    await delivery.run_once(datetime.now(UTC))
    completed = await delivery.get_task(str(context.enterprise_id), str(task_id))
    assert completed is not None
    assert (completed["state"], completed["admitted"], completed["response"]) == (
        "completed",
        False,
        "done",
    )


@pytest.mark.asyncio
async def test_delivery_declares_shared_workspace_to_runtime(client: TestClient) -> None:
    context = await _create_context(client, instance_count=1, capacity=1)
    session_id = await _create_session(client, context)
    await _set_valid_session_secret(client, context, session_id)
    await client.app[KEY_DB].pool.execute(
        "UPDATE enterprise_agent_sessions SET workspace = $2 WHERE id = $1",
        session_id,
        json.dumps({"kind": "shared", "path": "teams/alpha"}),
    )
    await _enqueue(
        client.app[KEY_ENTERPRISE_SCHEDULER],
        context,
        session_id,
        deadline_at=datetime.now(UTC) + timedelta(hours=1),
    )
    await client.app[KEY_ENTERPRISE_SCHEDULER].reserve_ready_turns(
        str(context.enterprise_id), datetime.now(UTC)
    )

    managed = _ManagedClient()
    delivery = await _delivery(client, managed)
    await delivery.run_once(datetime.now(UTC))

    assert managed.put_bodies[0]["workspace_kind"] == "shared"
    assert managed.put_bodies[0]["workdir"] == "/data/teams/alpha"


@pytest.mark.asyncio
async def test_delivery_persists_cancel_and_answer_results(client: TestClient) -> None:
    context = await _create_context(client, instance_count=1, capacity=1)
    session_id = await _create_session(client, context)
    await _set_valid_session_secret(client, context, session_id)
    task_id, _ = await _enqueue(
        client.app[KEY_ENTERPRISE_SCHEDULER],
        context,
        session_id,
        deadline_at=datetime.now(UTC) + timedelta(hours=1),
    )
    await client.app[KEY_ENTERPRISE_SCHEDULER].reserve_ready_turns(
        str(context.enterprise_id), datetime.now(UTC)
    )
    managed = _ManagedClient()
    delivery = await _delivery(client, managed)
    await delivery.run_once(datetime.now(UTC))

    waiting_revision = str(uuid.uuid4())
    current = managed.operations[str(task_id)]
    managed.operations[str(task_id)] = RuntimeOperation(
        **{
            **current.__dict__,
            "state": "waiting_input",
            "ever_spawned": True,
            "phase": "executing",
            "waiting": {
                "token": waiting_revision,
                "kind": "question",
                "title": "Choice",
                "description": "Continue?",
                "options": ["yes", "no"],
                "questions": [],
            },
            "updated_at": datetime.now(UTC),
        }
    )
    await delivery.run_once(datetime.now(UTC))
    waiting_task = await delivery.get_task(str(context.enterprise_id), str(task_id))
    assert waiting_task is not None
    stored_waiting = json.loads(waiting_task["waiting"])
    assert stored_waiting["token"] == waiting_revision
    assert stored_waiting["podium_waiting_revision"] == waiting_revision
    answer_id = str(uuid.uuid4())
    status = await delivery.enqueue_answer(
        enterprise_id=str(context.enterprise_id),
        task_id=str(task_id),
        answer_id=answer_id,
        waiting_revision=waiting_revision,
        answer={"choice": "yes"},
        request_hash=b"x" * 32,
        now=datetime.now(UTC),
    )
    assert status == "pending"
    await client.app[KEY_DB].pool.execute("CREATE SCHEMA podium_runtime")
    await client.app[KEY_DB].pool.execute(
        "CREATE TABLE podium_runtime.managed_answers("
        " enterprise_id UUID NOT NULL, answer_id UUID NOT NULL, result_json JSONB NOT NULL,"
        " PRIMARY KEY(enterprise_id, answer_id))"
    )
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO podium_runtime.managed_answers(enterprise_id, answer_id, result_json)"
        " VALUES ($1, $2, $3)",
        context.enterprise_id,
        uuid.UUID(answer_id),
        json.dumps({"accepted": None, "operation_id": str(task_id)}),
    )
    managed.lose_first_answer_response = True
    await delivery.run_once(datetime.now(UTC))
    pending = await client.app[KEY_DB].pool.fetchrow(
        "SELECT state, result_code FROM enterprise_task_answers WHERE id = $1",
        uuid.UUID(answer_id),
    )
    assert pending is not None and tuple(pending) == ("pending", None)
    assert managed.answer_attempts == 1

    await delivery.run_once(datetime.now(UTC))
    still_pending = await client.app[KEY_DB].pool.fetchrow(
        "SELECT state, result_code FROM enterprise_task_answers WHERE id = $1",
        uuid.UUID(answer_id),
    )
    assert still_pending is not None and tuple(still_pending) == ("pending", None)
    assert managed.answer_attempts == 2

    await client.app[KEY_DB].pool.execute(
        "UPDATE podium_runtime.managed_answers SET result_json = $3"
        " WHERE enterprise_id = $1 AND answer_id = $2",
        context.enterprise_id,
        uuid.UUID(answer_id),
        json.dumps({"accepted": True, "code": None, "message": None}),
    )
    await delivery.run_once(datetime.now(UTC))
    answer = await client.app[KEY_DB].pool.fetchrow(
        "SELECT state, result_code FROM enterprise_task_answers WHERE id = $1",
        uuid.UUID(answer_id),
    )
    task = await delivery.get_task(str(context.enterprise_id), str(task_id))
    assert answer is not None and tuple(answer) == ("accepted", None)
    assert task is not None and task["state"] == "running"
    assert managed.answer_attempts == 2

    assert (
        await delivery.request_cancel(
            enterprise_id=str(context.enterprise_id),
            task_id=str(task_id),
            reason="user_cancelled",
            now=datetime.now(UTC),
        )
        == "cancelling"
    )
    generation = uuid.uuid4()
    await client.app[KEY_DB].pool.execute(
        "UPDATE enterprise_agent_sessions"
        " SET checkpoint_generation = $2, checkpoint_manifest_sha256 = $3 WHERE id = $1",
        session_id,
        generation,
        "b" * 64,
    )
    current = managed.operations[str(task_id)]
    managed.operations[str(task_id)] = RuntimeOperation(
        **{
            **current.__dict__,
            "checkpoint_generation": str(generation),
            "updated_at": datetime.now(UTC),
        }
    )
    await delivery.run_once(datetime.now(UTC))
    cancelled = await delivery.get_task(str(context.enterprise_id), str(task_id))
    assert cancelled is not None
    assert (cancelled["state"], cancelled["admitted"]) == ("cancelled", False)


@pytest.mark.asyncio
async def test_cancel_before_put_persists_private_cancel_record(client: TestClient) -> None:
    context = await _create_context(client, instance_count=1, capacity=1)
    session_id = await _create_session(client, context)
    await _set_valid_session_secret(client, context, session_id)
    task_id, _ = await _enqueue(
        client.app[KEY_ENTERPRISE_SCHEDULER],
        context,
        session_id,
        deadline_at=datetime.now(UTC) + timedelta(hours=1),
    )
    await client.app[KEY_ENTERPRISE_SCHEDULER].reserve_ready_turns(
        str(context.enterprise_id), datetime.now(UTC)
    )
    managed = _ManagedClient()
    delivery = await _delivery(client, managed)
    claims = await delivery.claim_dispatches(datetime.now(UTC))
    assert len(claims) == 1
    assert (
        await delivery.request_cancel(
            enterprise_id=str(context.enterprise_id),
            task_id=str(task_id),
            reason="user_cancelled",
            now=datetime.now(UTC),
        )
        == "cancelling"
    )
    await delivery._deliver_claim(claims[0])
    task = await delivery.get_task(str(context.enterprise_id), str(task_id))
    assert task is not None
    assert (task["state"], task["admitted"], task["ever_spawned"]) == (
        "cancelled",
        False,
        False,
    )
    assert managed.put_attempts == 0
    assert managed.cancel_attempts == 1


@pytest.mark.asyncio
async def test_runtime_observations_do_not_wait_for_an_unreachable_task(
    client: TestClient,
) -> None:
    context = await _create_context(client, instance_count=1, capacity=2)
    session_ids = [await _create_session(client, context) for _ in range(2)]
    for session_id in session_ids:
        await _set_valid_session_secret(client, context, session_id)
    task_ids = []
    for session_id in session_ids:
        task_id, _ = await _enqueue(
            client.app[KEY_ENTERPRISE_SCHEDULER],
            context,
            session_id,
            deadline_at=datetime.now(UTC) + timedelta(hours=1),
        )
        task_ids.append(task_id)
    await client.app[KEY_ENTERPRISE_SCHEDULER].reserve_ready_turns(
        str(context.enterprise_id), datetime.now(UTC)
    )
    managed = _ManagedClient()
    delivery = await _delivery(client, managed)
    await delivery.run_once(datetime.now(UTC))

    blocked_id, fast_id = (str(task_id) for task_id in task_ids)
    managed.blocked_operation_id = blocked_id
    managed.fast_operation_id = fast_id
    await client.app[KEY_DB].pool.execute(
        "UPDATE enterprise_agent_tasks SET observed_at = $2 WHERE id = $1",
        uuid.UUID(blocked_id),
        datetime(2000, 1, 1, tzinfo=UTC),
    )
    await client.app[KEY_DB].pool.execute(
        "UPDATE enterprise_agent_tasks SET observed_at = $2 WHERE id = $1",
        uuid.UUID(fast_id),
        datetime(2001, 1, 1, tzinfo=UTC),
    )
    observation = asyncio.create_task(delivery.run_once(datetime.now(UTC)))
    try:
        await asyncio.wait_for(managed.blocked_entered.wait(), timeout=1)
        await asyncio.wait_for(managed.fast_observed.wait(), timeout=1)
    finally:
        managed.release_blocked.set()
        await observation


@pytest.mark.asyncio
async def test_older_runtime_observation_cannot_clear_waiting_input(client: TestClient) -> None:
    context = await _create_context(client, instance_count=1, capacity=1)
    session_id = await _create_session(client, context)
    await _set_valid_session_secret(client, context, session_id)
    task_id, _ = await _enqueue(
        client.app[KEY_ENTERPRISE_SCHEDULER],
        context,
        session_id,
        deadline_at=datetime.now(UTC) + timedelta(hours=1),
    )
    await client.app[KEY_ENTERPRISE_SCHEDULER].reserve_ready_turns(
        str(context.enterprise_id), datetime.now(UTC)
    )
    managed = _ManagedClient()
    delivery = await _delivery(client, managed)
    await delivery.run_once(datetime.now(UTC))

    revision = str(uuid.uuid4())
    newer_at = datetime.now(UTC)
    current = managed.operations[str(task_id)]
    waiting = RuntimeOperation(
        **{
            **current.__dict__,
            "state": "waiting_input",
            "ever_spawned": True,
            "phase": "executing",
            "waiting": {
                "token": revision,
                "kind": "question",
                "title": "Continue",
                "description": "Continue?",
                "options": ["yes", "no"],
                "questions": [],
            },
            "updated_at": newer_at,
        }
    )
    managed.operations[str(task_id)] = waiting
    await delivery.run_once(datetime.now(UTC))

    managed.operations[str(task_id)] = RuntimeOperation(
        **{
            **waiting.__dict__,
            "state": "running",
            "waiting": None,
            "updated_at": newer_at - timedelta(seconds=1),
        }
    )
    await delivery.run_once(datetime.now(UTC))
    task = await delivery.get_task(str(context.enterprise_id), str(task_id))
    assert task is not None
    assert task["state"] == "waiting_input"
    stored_waiting = json.loads(task["waiting"])
    assert stored_waiting["token"] == revision


@pytest.mark.asyncio
async def test_managed_client_sends_private_identity_headers() -> None:
    operation_id = str(uuid.uuid4())
    session_id = str(uuid.uuid4())
    boot_id = str(uuid.uuid4())
    captured: dict[str, object] = {}

    async def put_task(request: web.Request) -> web.Response:
        captured["authorization"] = request.headers.get("Authorization")
        captured["boot_id"] = request.headers.get("X-Podium-Boot-ID")
        captured["owner_epoch"] = request.headers.get("X-Podium-Session-Epoch")
        captured["body"] = await request.json()
        return web.json_response(
            {
                "operation_id": operation_id,
                "site_session_id": session_id,
                "session_seq": 1,
                "session_id": "podium-session",
                "turn_id": "turn-1",
                "state": "accepted",
                "boot_id": boot_id,
                "owner_epoch": 7,
                "ever_spawned": False,
                "processes_reaped": False,
                "phase": "restoring",
                "checkpoint_generation": None,
                "waiting": None,
                "response": None,
                "error": None,
                "updated_at": datetime.now(UTC).isoformat(),
            },
            status=202,
        )

    app = web.Application()
    app.router.add_put("/api/managed/v1/tasks/{operation_id}", put_task)
    server = TestServer(app)
    await server.start_server()
    managed_client = ManagedPodiumClient()
    try:
        operation = await managed_client.put_task(
            ManagedInstanceConnection(str(server.make_url("")), "instance-secret"),
            operation_id,
            boot_id,
            7,
            {"site_session_id": session_id},
        )
    finally:
        await managed_client.close()
        await server.close()
    assert operation.operation_id == operation_id
    assert captured == {
        "authorization": "Bearer instance-secret",
        "boot_id": boot_id,
        "owner_epoch": "7",
        "body": {"site_session_id": session_id},
    }
