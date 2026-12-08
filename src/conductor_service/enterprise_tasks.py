"""Public enterprise session and task persistence operations."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

import asyncpg

from conductor_service.db import Database
from conductor_service.enterprise_delivery import EnterpriseDelivery
from conductor_service.enterprise_scheduler import EnterpriseScheduler, SessionStateUnavailableError
from conductor_service.enterprise_store import (
    EnterpriseStore,
    RequestResourceIds,
    canonical_request_hash,
)

TERMINAL_TASK_STATES = frozenset({"completed", "failed", "cancelled", "timed_out", "incomplete"})
TASK_STATES = frozenset(
    {
        "queued",
        "dispatching",
        "accepted",
        "running",
        "waiting_input",
        "runtime_unconfirmed",
        "cancelling",
        *TERMINAL_TASK_STATES,
    }
)
_OBSERVATION_MAX_AGE = timedelta(seconds=10)


class EnterpriseTaskError(Exception):
    """A public task request cannot be accepted."""

    def __init__(self, status: int, code: str, message: str, *, retry_after: int | None = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.retry_after = retry_after


@dataclass(frozen=True)
class TaskView:
    row: asyncpg.Record
    queue_reason: str | None


class EnterpriseTasks:
    """Create and query public enterprise sessions and tasks."""

    def __init__(
        self,
        database: Database,
        store: EnterpriseStore,
        scheduler: EnterpriseScheduler,
        delivery: EnterpriseDelivery,
        max_queued_tasks: int,
    ) -> None:
        self._db = database
        self._store = store
        self._scheduler = scheduler
        self._delivery = delivery
        self._max_queued_tasks = max_queued_tasks

    async def create_session(
        self,
        *,
        enterprise_id: str,
        created_by_kind: Literal["user", "iam"],
        created_by_id: str,
        endpoint_id: str,
        model: str,
        workspace: dict[str, object],
        first_task: dict[str, object],
        request_key: str,
        now: datetime,
    ) -> tuple[str, asyncpg.Record, TaskView]:
        normalized = {
            "llm_endpoint_id": endpoint_id,
            "model": model,
            "workspace": workspace,
            "first_task": first_task,
        }
        request_hash = canonical_request_hash(normalized)
        session_id = str(uuid.uuid4())
        task_id = str(uuid.uuid4())

        async def create(connection: asyncpg.Connection) -> RequestResourceIds:
            enterprise_uuid = uuid.UUID(enterprise_id)
            await EnterpriseScheduler._lock_enterprise(connection, enterprise_uuid)
            endpoint = await connection.fetchrow(
                "SELECT id, revision, provider, auth_mode, protocol, base_url, models,"
                " encrypted_api_key, enabled FROM enterprise_llm_endpoints"
                " WHERE enterprise_id = $1 AND id = $2 FOR SHARE",
                enterprise_uuid,
                uuid.UUID(endpoint_id),
            )
            if endpoint is None:
                raise EnterpriseTaskError(404, "not_found", "LLM endpoint not found")
            if not endpoint["enabled"]:
                raise EnterpriseTaskError(409, "endpoint_disabled", "LLM endpoint is disabled")
            if model not in endpoint["models"]:
                raise EnterpriseTaskError(
                    400, "invalid_request", "model is not available from the LLM endpoint"
                )
            cluster = await connection.fetchrow(
                "SELECT c.id, i.provider_versions FROM enterprise_runtime_clusters c"
                " JOIN enterprise_images i ON i.id = c.image_id"
                " WHERE c.enterprise_id = $1 FOR SHARE OF c, i",
                enterprise_uuid,
            )
            if cluster is None:
                raise EnterpriseTaskError(
                    409, "runtime_cluster_required", "runtime cluster has not been created"
                )
            provider_versions = _json_object(cluster["provider_versions"])
            if endpoint["provider"] not in provider_versions:
                raise EnterpriseTaskError(
                    409,
                    "provider_unavailable",
                    "runtime image does not provide the selected LLM provider",
                )
            await self._require_queue_capacity(connection, enterprise_uuid)
            snapshot = {
                "endpoint_id": str(endpoint["id"]),
                "revision": int(endpoint["revision"]),
                "provider": endpoint["provider"],
                "auth_mode": endpoint["auth_mode"],
                "protocol": endpoint["protocol"],
                "base_url": endpoint["base_url"],
                "model": model,
            }
            await connection.execute(
                "INSERT INTO enterprise_agent_sessions("
                " enterprise_id, id, cluster_id, provider, model, endpoint_id,"
                " endpoint_revision, endpoint_snapshot, encrypted_api_key, workspace,"
                " created_at, updated_at)"
                " VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)",
                enterprise_uuid,
                uuid.UUID(session_id),
                cluster["id"],
                endpoint["provider"],
                model,
                endpoint["id"],
                endpoint["revision"],
                json.dumps(snapshot, separators=(",", ":")),
                bytes(endpoint["encrypted_api_key"]),
                json.dumps(workspace, separators=(",", ":")),
                now,
            )
            queued = await self._scheduler.enqueue_task_on(
                connection,
                enterprise_id=enterprise_id,
                session_id=session_id,
                task_id=task_id,
                created_by_kind=created_by_kind,
                created_by_id=created_by_id,
                request_body=first_task,
                request_hash=canonical_request_hash(first_task),
                deadline_at=now + timedelta(seconds=int(first_task["timeout_seconds"])),
                now=now,
            )
            assert queued is not None
            return RequestResourceIds(session_id=session_id, task_id=task_id)

        result = await self._store.execute_idempotent_request(
            enterprise_id=enterprise_id,
            operation="create_session",
            parent_id="",
            key=request_key,
            request_hash=request_hash,
            create_resource=create,
        )
        if result.status == "conflict":
            raise EnterpriseTaskError(
                409,
                "idempotency_conflict",
                "Idempotency-Key was already used for a different request",
            )
        assert result.session_id is not None and result.task_id is not None
        session = await self.get_session(enterprise_id, result.session_id)
        task = await self.get_task(enterprise_id, result.task_id, now)
        assert session is not None and task is not None
        return result.status, session, task

    async def create_task(
        self,
        *,
        enterprise_id: str,
        session_id: str,
        created_by_kind: Literal["user", "iam"],
        created_by_id: str,
        task: dict[str, object],
        request_key: str,
        now: datetime,
    ) -> tuple[str, TaskView]:
        request_hash = canonical_request_hash(task)
        task_id = str(uuid.uuid4())

        async def create(connection: asyncpg.Connection) -> RequestResourceIds:
            enterprise_uuid = uuid.UUID(enterprise_id)
            await EnterpriseScheduler._lock_enterprise(connection, enterprise_uuid)
            exists = await connection.fetchval(
                "SELECT EXISTS(SELECT 1 FROM enterprise_agent_sessions"
                " WHERE enterprise_id = $1 AND id = $2)",
                enterprise_uuid,
                uuid.UUID(session_id),
            )
            if not exists:
                raise EnterpriseTaskError(404, "not_found", "session not found")
            await self._require_queue_capacity(connection, enterprise_uuid)
            try:
                queued = await self._scheduler.enqueue_task_on(
                    connection,
                    enterprise_id=enterprise_id,
                    session_id=session_id,
                    task_id=task_id,
                    created_by_kind=created_by_kind,
                    created_by_id=created_by_id,
                    request_body=task,
                    request_hash=request_hash,
                    deadline_at=now + timedelta(seconds=int(task["timeout_seconds"])),
                    now=now,
                )
            except SessionStateUnavailableError as exc:
                raise EnterpriseTaskError(409, exc.code, str(exc)) from exc
            if queued is None:
                raise EnterpriseTaskError(404, "not_found", "session not found")
            return RequestResourceIds(task_id=task_id)

        result = await self._store.execute_idempotent_request(
            enterprise_id=enterprise_id,
            operation="create_task",
            parent_id=session_id,
            key=request_key,
            request_hash=request_hash,
            create_resource=create,
        )
        if result.status == "conflict":
            raise EnterpriseTaskError(
                409,
                "idempotency_conflict",
                "Idempotency-Key was already used for a different request",
            )
        assert result.task_id is not None
        view = await self.get_task(enterprise_id, result.task_id, now)
        assert view is not None
        return result.status, view

    async def create_answer(
        self,
        *,
        enterprise_id: str,
        task_id: str,
        waiting_revision: str,
        answer: dict[str, object],
        request_key: str,
        now: datetime,
    ) -> tuple[str, TaskView]:
        normalized = {"waiting_token": waiting_revision, "answer": answer}
        request_hash = canonical_request_hash(normalized)
        answer_id = str(uuid.uuid4())

        async def create(connection: asyncpg.Connection) -> RequestResourceIds:
            result = await self._delivery.enqueue_answer(
                enterprise_id=enterprise_id,
                task_id=task_id,
                answer_id=answer_id,
                waiting_revision=waiting_revision,
                answer=answer,
                request_hash=request_hash,
                now=now,
                connection=connection,
            )
            if result == "not_found":
                raise EnterpriseTaskError(404, "not_found", "task not found")
            if result == "not_waiting":
                raise EnterpriseTaskError(409, "not_waiting", "task is not waiting for this answer")
            return RequestResourceIds(task_id=task_id, answer_id=answer_id)

        result = await self._store.execute_idempotent_request(
            enterprise_id=enterprise_id,
            operation="answer_task",
            parent_id=task_id,
            key=request_key,
            request_hash=request_hash,
            create_resource=create,
        )
        if result.status == "conflict":
            raise EnterpriseTaskError(
                409,
                "idempotency_conflict",
                "Idempotency-Key was already used for a different request",
            )
        view = await self.get_task(enterprise_id, task_id, now)
        if view is None:
            raise EnterpriseTaskError(404, "not_found", "task not found")
        return result.status, view

    async def cancel_task(self, enterprise_id: str, task_id: str, now: datetime) -> TaskView:
        state = await self._delivery.request_cancel(
            enterprise_id=enterprise_id,
            task_id=task_id,
            reason="user_cancelled",
            now=now,
        )
        if state is None:
            raise EnterpriseTaskError(404, "not_found", "task not found")
        view = await self.get_task(enterprise_id, task_id, now)
        assert view is not None
        return view

    async def get_session(self, enterprise_id: str, session_id: str) -> asyncpg.Record | None:
        return await self._db.pool.fetchrow(
            "SELECT s.*, (SELECT COUNT(*) FROM enterprise_agent_tasks t"
            " WHERE t.enterprise_id = s.enterprise_id AND t.session_id = s.id"
            "   AND t.state = 'queued') AS queued_tasks"
            " FROM enterprise_agent_sessions s WHERE s.enterprise_id = $1 AND s.id = $2",
            uuid.UUID(enterprise_id),
            uuid.UUID(session_id),
        )

    async def list_sessions(
        self, enterprise_id: str, limit: int, offset: int
    ) -> tuple[list[asyncpg.Record], int]:
        enterprise_uuid = uuid.UUID(enterprise_id)
        rows = await self._db.pool.fetch(
            "SELECT s.*, (SELECT COUNT(*) FROM enterprise_agent_tasks t"
            " WHERE t.enterprise_id = s.enterprise_id AND t.session_id = s.id"
            "   AND t.state = 'queued') AS queued_tasks"
            " FROM enterprise_agent_sessions s WHERE s.enterprise_id = $1"
            " ORDER BY s.created_at DESC, s.id DESC LIMIT $2 OFFSET $3",
            enterprise_uuid,
            limit,
            offset,
        )
        total = await self._db.pool.fetchval(
            "SELECT COUNT(*) FROM enterprise_agent_sessions WHERE enterprise_id = $1",
            enterprise_uuid,
        )
        return list(rows), int(total)

    async def get_task(self, enterprise_id: str, task_id: str, now: datetime) -> TaskView | None:
        rows = await self._task_rows(
            enterprise_id, task_id=task_id, session_id=None, state=None, limit=1, offset=0
        )
        if not rows:
            return None
        reasons = await self._queue_reasons(enterprise_id, rows, now)
        return TaskView(rows[0], reasons.get(rows[0]["id"]))

    async def list_tasks(
        self,
        enterprise_id: str,
        *,
        session_id: str | None,
        state: str | None,
        limit: int,
        offset: int,
        session_order: bool,
        now: datetime,
    ) -> tuple[list[TaskView], int]:
        rows = await self._task_rows(
            enterprise_id,
            task_id=None,
            session_id=session_id,
            state=state,
            limit=limit,
            offset=offset,
            session_order=session_order,
        )
        enterprise_uuid = uuid.UUID(enterprise_id)
        session_uuid = uuid.UUID(session_id) if session_id else None
        total = await self._db.pool.fetchval(
            "SELECT COUNT(*) FROM enterprise_agent_tasks"
            " WHERE enterprise_id = $1 AND ($2::uuid IS NULL OR session_id = $2)"
            "   AND ($3::text IS NULL OR state = $3)",
            enterprise_uuid,
            session_uuid,
            state,
        )
        reasons = await self._queue_reasons(enterprise_id, rows, now)
        return [TaskView(row, reasons.get(row["id"])) for row in rows], int(total)

    async def _task_rows(
        self,
        enterprise_id: str,
        *,
        task_id: str | None,
        session_id: str | None,
        state: str | None,
        limit: int,
        offset: int,
        session_order: bool = False,
    ) -> list[asyncpg.Record]:
        order = "t.session_seq ASC" if session_order else "t.created_at DESC, t.id DESC"
        rows = await self._db.pool.fetch(
            "SELECT t.*, s.active_task_id AS session_active_task_id,"
            " s.blocked_reason AS session_blocked_reason, s.home_instance_id, s.cluster_id,"
            " EXISTS(SELECT 1 FROM enterprise_agent_tasks earlier"
            "   WHERE earlier.enterprise_id = t.enterprise_id"
            "     AND earlier.session_id = t.session_id"
            "     AND earlier.session_seq < t.session_seq"
            "     AND earlier.state NOT IN ('completed','failed','cancelled','timed_out','incomplete'))"
            "   AS earlier_nonterminal"
            " FROM enterprise_agent_tasks t"
            " JOIN enterprise_agent_sessions s"
            "   ON s.enterprise_id = t.enterprise_id AND s.id = t.session_id"
            " WHERE t.enterprise_id = $1 AND ($2::uuid IS NULL OR t.id = $2)"
            "   AND ($3::uuid IS NULL OR t.session_id = $3)"
            "   AND ($4::text IS NULL OR t.state = $4)"
            f" ORDER BY {order} LIMIT $5 OFFSET $6",
            uuid.UUID(enterprise_id),
            uuid.UUID(task_id) if task_id else None,
            uuid.UUID(session_id) if session_id else None,
            state,
            limit,
            offset,
        )
        return list(rows)

    async def _queue_reasons(
        self, enterprise_id: str, rows: list[asyncpg.Record], now: datetime
    ) -> dict[uuid.UUID, str | None]:
        if not any(row["state"] == "queued" for row in rows):
            return {}
        cluster_ids = list({row["cluster_id"] for row in rows})
        instances = await self._db.pool.fetch(
            "SELECT i.id, i.cluster_id, i.admission_state, i.state, i.observed_at,"
            " c.state AS cluster_state, c.max_baton_processes,"
            " (SELECT COUNT(*) FROM enterprise_agent_tasks t"
            "   WHERE t.enterprise_id = i.enterprise_id AND t.instance_id = i.id"
            "     AND t.admitted) AS admitted_turns"
            " FROM enterprise_runtime_instances i"
            " JOIN enterprise_runtime_clusters c"
            "   ON c.enterprise_id = i.enterprise_id AND c.id = i.cluster_id"
            " WHERE i.enterprise_id = $1 AND i.cluster_id = ANY($2::uuid[])",
            uuid.UUID(enterprise_id),
            cluster_ids,
        )
        clusters = await self._db.pool.fetch(
            "SELECT id, state FROM enterprise_runtime_clusters"
            " WHERE enterprise_id = $1 AND id = ANY($2::uuid[])",
            uuid.UUID(enterprise_id),
            cluster_ids,
        )
        cluster_states = {row["id"]: row["state"] for row in clusters}
        by_id = {row["id"]: row for row in instances}
        by_cluster: dict[uuid.UUID, list[asyncpg.Record]] = {}
        for instance in instances:
            by_cluster.setdefault(instance["cluster_id"], []).append(instance)
        reasons: dict[uuid.UUID, str | None] = {}
        for row in rows:
            if row["state"] != "queued":
                continue
            if row["session_blocked_reason"] is not None:
                reasons[row["id"]] = "recovery_required"
                continue
            if row["earlier_nonterminal"]:
                reasons[row["id"]] = "session_busy"
                continue
            home_id = row["home_instance_id"]
            if home_id is not None:
                reasons[row["id"]] = _instance_queue_reason(by_id.get(home_id), now)
                continue
            candidates = by_cluster.get(row["cluster_id"], [])
            ready = [item for item in candidates if _instance_can_admit(item, now)]
            if ready:
                reasons[row["id"]] = None
            elif any(item["state"] == "recovery_required" for item in candidates):
                reasons[row["id"]] = "recovery_required"
            elif (
                any(item["state"] == "starting" for item in candidates)
                or not candidates
                and cluster_states.get(row["cluster_id"]) == "provisioning"
            ):
                reasons[row["id"]] = "runtime_starting"
            elif any(
                item["admission_state"] == "active"
                and item["state"] == "ready"
                and item["observed_at"] is not None
                and item["observed_at"] >= now - _OBSERVATION_MAX_AGE
                for item in candidates
            ):
                reasons[row["id"]] = "capacity_full"
            else:
                reasons[row["id"]] = "home_unavailable"
        return reasons

    async def _require_queue_capacity(
        self, connection: asyncpg.Connection, enterprise_id: uuid.UUID
    ) -> None:
        count = await connection.fetchval(
            "SELECT COUNT(*) FROM enterprise_agent_tasks"
            " WHERE enterprise_id = $1 AND state = 'queued'",
            enterprise_id,
        )
        if int(count) >= self._max_queued_tasks:
            raise EnterpriseTaskError(
                429,
                "queue_full",
                "enterprise task queue is full",
                retry_after=1,
            )


def task_observation(row: asyncpg.Record, now: datetime) -> str:
    if row["state"] in TERMINAL_TASK_STATES:
        return "finished"
    observed_at = row["observed_at"]
    if observed_at is None:
        return "pending"
    if observed_at < now - _OBSERVATION_MAX_AGE:
        return "stale"
    return "fresh"


def _instance_queue_reason(instance: asyncpg.Record | None, now: datetime) -> str:
    if instance is None:
        return "home_unavailable"
    if instance["state"] == "recovery_required":
        return "recovery_required"
    if instance["state"] == "starting":
        return "runtime_starting"
    if _instance_can_admit(instance, now):
        return None
    if (
        instance["admission_state"] == "active"
        and instance["state"] == "ready"
        and instance["observed_at"] is not None
        and instance["observed_at"] >= now - _OBSERVATION_MAX_AGE
    ):
        return "capacity_full"
    return "home_unavailable"


def _instance_can_admit(instance: asyncpg.Record, now: datetime) -> bool:
    return bool(
        instance["admission_state"] == "active"
        and instance["state"] == "ready"
        and instance["observed_at"] is not None
        and instance["observed_at"] >= now - _OBSERVATION_MAX_AGE
        and int(instance["admitted_turns"]) < int(instance["max_baton_processes"])
    )


def _json_object(value: object) -> dict[str, object]:
    if isinstance(value, str):
        value = json.loads(value)
    return dict(value) if isinstance(value, dict) else {}
