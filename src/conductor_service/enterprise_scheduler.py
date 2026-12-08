"""Persistent enterprise task queue and turn admission scheduling."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from fractions import Fraction
from typing import Literal

import asyncpg

from conductor_service.db import Database

_OBSERVATION_MAX_AGE = timedelta(seconds=10)
_TERMINAL_STATES = frozenset({"completed", "failed", "cancelled", "timed_out", "incomplete"})


@dataclass(frozen=True)
class QueuedTask:
    task_id: str
    session_id: str
    session_seq: int


@dataclass(frozen=True)
class TurnReservation:
    task_id: str
    session_id: str
    session_seq: int
    instance_id: str
    boot_id: str
    owner_epoch: int


@dataclass(frozen=True)
class DeadlineScanResult:
    timed_out_task_ids: tuple[str, ...]
    cancellation_task_ids: tuple[str, ...]


@dataclass
class _InstanceCapacity:
    id: uuid.UUID
    cluster_id: uuid.UUID
    ordinal: int
    boot_id: uuid.UUID | None
    admission_state: str
    state: str
    observed_at: datetime | None
    maximum: int
    admitted: int
    bound_sessions: int

    def can_admit(self, now: datetime) -> bool:
        return (
            self.admission_state == "active"
            and self.state == "ready"
            and self.boot_id is not None
            and self.observed_at is not None
            and self.observed_at >= now - _OBSERVATION_MAX_AGE
            and self.admitted < self.maximum
        )


class EnterpriseScheduler:
    """Persist queue order and reserve turn capacity without network operations."""

    def __init__(self, database: Database) -> None:
        self._db = database

    async def enqueue_task(
        self,
        *,
        enterprise_id: str,
        session_id: str,
        task_id: str,
        created_by_kind: Literal["user", "iam"],
        created_by_id: str,
        request_body: dict[str, object],
        request_hash: bytes,
        deadline_at: datetime,
        now: datetime,
    ) -> QueuedTask | None:
        """Append one task after locking its enterprise and session."""
        async with self._db.pool.acquire() as connection, connection.transaction():
            return await self.enqueue_task_on(
                connection,
                enterprise_id=enterprise_id,
                session_id=session_id,
                task_id=task_id,
                created_by_kind=created_by_kind,
                created_by_id=created_by_id,
                request_body=request_body,
                request_hash=request_hash,
                deadline_at=deadline_at,
                now=now,
            )

    async def enqueue_task_on(
        self,
        connection: asyncpg.Connection,
        *,
        enterprise_id: str,
        session_id: str,
        task_id: str,
        created_by_kind: Literal["user", "iam"],
        created_by_id: str,
        request_body: dict[str, object],
        request_hash: bytes,
        deadline_at: datetime,
        now: datetime,
    ) -> QueuedTask | None:
        """Append a task using the caller's transaction for request-key integration."""
        enterprise_uuid = uuid.UUID(enterprise_id)
        session_uuid = uuid.UUID(session_id)
        task_uuid = uuid.UUID(task_id)
        await self._lock_enterprise(connection, enterprise_uuid)
        session = await connection.fetchrow(
            "SELECT next_seq, active_task_id, ready_ticket"
            " FROM enterprise_agent_sessions"
            " WHERE enterprise_id = $1 AND id = $2 FOR UPDATE",
            enterprise_uuid,
            session_uuid,
        )
        if session is None:
            return None

        session_seq = int(session["next_seq"])
        await connection.execute(
            "INSERT INTO enterprise_agent_tasks("
            " enterprise_id, id, session_id, session_seq, created_by_kind, created_by_id,"
            " request_body, request_hash, state, deadline_at, created_at, updated_at)"
            " VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'queued', $9, $10, $10)",
            enterprise_uuid,
            task_uuid,
            session_uuid,
            session_seq,
            created_by_kind,
            created_by_id,
            json.dumps(request_body, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
            request_hash,
            deadline_at,
            now,
        )
        await connection.execute(
            "UPDATE enterprise_agent_sessions"
            " SET next_seq = next_seq + 1,"
            " ready_ticket = CASE"
            "   WHEN active_task_id IS NULL AND ready_ticket IS NULL"
            "   THEN nextval('enterprise_ready_ticket_sequence')"
            "   ELSE ready_ticket END,"
            " updated_at = $3"
            " WHERE enterprise_id = $1 AND id = $2",
            enterprise_uuid,
            session_uuid,
            now,
        )
        return QueuedTask(str(task_uuid), str(session_uuid), session_seq)

    async def reserve_ready_turns(
        self,
        enterprise_id: str,
        now: datetime,
        *,
        limit: int = 100,
    ) -> list[TurnReservation]:
        """Reserve capacity for ready session heads in fair ticket order."""
        if limit < 1 or limit > 100:
            raise ValueError("reservation limit must be between 1 and 100")
        enterprise_uuid = uuid.UUID(enterprise_id)
        async with self._db.pool.acquire() as connection, connection.transaction():
            if not await self._try_lock_enterprise(connection, enterprise_uuid):
                return []
            await self._scan_deadlines(connection, enterprise_uuid, now)
            candidates = await connection.fetch(
                "SELECT s.id AS session_id, s.cluster_id, s.home_instance_id,"
                " s.owner_instance_id, s.owner_boot_id, s.owner_epoch, s.ready_ticket,"
                " t.id AS task_id, t.session_seq"
                " FROM enterprise_agent_sessions s"
                " JOIN LATERAL ("
                "   SELECT id, session_seq FROM enterprise_agent_tasks"
                "   WHERE enterprise_id = s.enterprise_id AND session_id = s.id"
                "     AND state = 'queued'"
                "   ORDER BY session_seq LIMIT 1"
                " ) t ON true"
                " WHERE s.enterprise_id = $1 AND s.ready_ticket IS NOT NULL"
                "   AND s.active_task_id IS NULL AND s.blocked_reason IS NULL"
                " ORDER BY s.ready_ticket FOR UPDATE OF s",
                enterprise_uuid,
            )
            instances = await self._load_instance_capacity(connection, enterprise_uuid)
            by_id = {item.id: item for item in instances}
            reservations: list[TurnReservation] = []
            for candidate in candidates:
                if len(reservations) >= limit:
                    break
                instance = self._select_instance(candidate, instances, by_id, now)
                if instance is None or instance.boot_id is None:
                    continue
                owner_changed = (
                    candidate["owner_instance_id"] != instance.id
                    or candidate["owner_boot_id"] != instance.boot_id
                )
                owner_epoch = int(candidate["owner_epoch"]) + int(owner_changed)
                task_id = candidate["task_id"]
                task_updated = await connection.fetchval(
                    "UPDATE enterprise_agent_tasks"
                    " SET state = 'dispatching', admitted = true, instance_id = $3,"
                    " owner_epoch = $4, updated_at = $5"
                    " WHERE enterprise_id = $1 AND id = $2 AND state = 'queued'"
                    " RETURNING id",
                    enterprise_uuid,
                    task_id,
                    instance.id,
                    owner_epoch,
                    now,
                )
                if task_updated is None:
                    continue
                session_updated = await connection.fetchval(
                    "UPDATE enterprise_agent_sessions"
                    " SET home_instance_id = COALESCE(home_instance_id, $3),"
                    " owner_instance_id = $3, owner_boot_id = $4, owner_epoch = $5,"
                    " active_task_id = $6, ready_ticket = NULL, updated_at = $7"
                    " WHERE enterprise_id = $1 AND id = $2 AND active_task_id IS NULL"
                    " RETURNING id",
                    enterprise_uuid,
                    candidate["session_id"],
                    instance.id,
                    instance.boot_id,
                    owner_epoch,
                    task_id,
                    now,
                )
                if session_updated is None:
                    raise RuntimeError("session became active while its enterprise was locked")
                instance.admitted += 1
                if candidate["home_instance_id"] is None:
                    instance.bound_sessions += 1
                reservations.append(
                    TurnReservation(
                        task_id=str(task_id),
                        session_id=str(candidate["session_id"]),
                        session_seq=int(candidate["session_seq"]),
                        instance_id=str(instance.id),
                        boot_id=str(instance.boot_id),
                        owner_epoch=owner_epoch,
                    )
                )
            return reservations

    async def scan_deadlines(self, enterprise_id: str, now: datetime) -> DeadlineScanResult:
        """Expire queued tasks and request cancellation for admitted tasks."""
        enterprise_uuid = uuid.UUID(enterprise_id)
        async with self._db.pool.acquire() as connection, connection.transaction():
            await self._lock_enterprise(connection, enterprise_uuid)
            return await self._scan_deadlines(connection, enterprise_uuid, now)

    async def finish_reserved_task(
        self,
        *,
        enterprise_id: str,
        task_id: str,
        instance_id: str,
        boot_id: str,
        owner_epoch: int,
        state: Literal["completed", "failed", "cancelled", "timed_out", "incomplete"],
        now: datetime,
        error_code: str | None = None,
        error_message: str | None = None,
    ) -> bool:
        """Release a confirmed terminal turn and make its next session task ready."""
        if state not in _TERMINAL_STATES:
            raise ValueError("state must be terminal")
        enterprise_uuid = uuid.UUID(enterprise_id)
        task_uuid = uuid.UUID(task_id)
        instance_uuid = uuid.UUID(instance_id)
        boot_uuid = uuid.UUID(boot_id)
        async with self._db.pool.acquire() as connection, connection.transaction():
            await self._lock_enterprise(connection, enterprise_uuid)
            row = await connection.fetchrow(
                "SELECT t.session_id, t.instance_id, t.owner_epoch AS task_owner_epoch,"
                " t.admitted, s.active_task_id, s.owner_instance_id, s.owner_boot_id,"
                " s.owner_epoch AS session_owner_epoch"
                " FROM enterprise_agent_tasks t"
                " JOIN enterprise_agent_sessions s"
                "   ON s.enterprise_id = t.enterprise_id AND s.id = t.session_id"
                " WHERE t.enterprise_id = $1 AND t.id = $2 FOR UPDATE OF t, s",
                enterprise_uuid,
                task_uuid,
            )
            if (
                row is None
                or not row["admitted"]
                or row["active_task_id"] != task_uuid
                or row["instance_id"] != instance_uuid
                or row["task_owner_epoch"] != owner_epoch
                or row["owner_instance_id"] != instance_uuid
                or row["owner_boot_id"] != boot_uuid
                or row["session_owner_epoch"] != owner_epoch
            ):
                return False
            await connection.execute(
                "UPDATE enterprise_agent_tasks"
                " SET state = $3, admitted = false, processes_reaped = true,"
                " error_code = $4, error_message = $5, finished_at = $6, updated_at = $6"
                " WHERE enterprise_id = $1 AND id = $2",
                enterprise_uuid,
                task_uuid,
                state,
                error_code,
                error_message,
                now,
            )
            await self._activate_next_head(connection, enterprise_uuid, row["session_id"], now)
            return True

    async def _scan_deadlines(
        self,
        connection: asyncpg.Connection,
        enterprise_id: uuid.UUID,
        now: datetime,
    ) -> DeadlineScanResult:
        expired_heads = await connection.fetch(
            "SELECT t.id, t.session_id"
            " FROM enterprise_agent_tasks t"
            " JOIN enterprise_agent_sessions s"
            "   ON s.enterprise_id = t.enterprise_id AND s.id = t.session_id"
            " WHERE t.enterprise_id = $1 AND t.state = 'queued' AND t.deadline_at <= $2"
            "   AND s.active_task_id IS NULL"
            "   AND NOT EXISTS ("
            "     SELECT 1 FROM enterprise_agent_tasks earlier"
            "     WHERE earlier.enterprise_id = t.enterprise_id"
            "       AND earlier.session_id = t.session_id AND earlier.state = 'queued'"
            "       AND earlier.session_seq < t.session_seq"
            "   )"
            " FOR UPDATE OF t, s",
            enterprise_id,
            now,
        )
        timed_out = await connection.fetch(
            "UPDATE enterprise_agent_tasks"
            " SET state = 'timed_out', terminal_target = 'timed_out',"
            " processes_reaped = true, error_code = 'deadline_exceeded',"
            " error_message = 'task deadline exceeded before admission',"
            " finished_at = $2, updated_at = $2"
            " WHERE enterprise_id = $1 AND state = 'queued' AND deadline_at <= $2"
            " RETURNING id",
            enterprise_id,
            now,
        )
        for session_id in dict.fromkeys(row["session_id"] for row in expired_heads):
            await self._activate_next_head(connection, enterprise_id, session_id, now)

        cancellation = await connection.fetch(
            "UPDATE enterprise_agent_tasks"
            " SET state = 'cancelling', terminal_target = 'timed_out',"
            " cancel_requested_at = COALESCE(cancel_requested_at, $2),"
            " error_code = 'deadline_exceeded', error_message = 'task deadline exceeded',"
            " updated_at = $2"
            " WHERE enterprise_id = $1 AND admitted AND deadline_at <= $2"
            "   AND terminal_target IS NULL"
            "   AND phase IS DISTINCT FROM 'checkpointing'"
            " RETURNING id",
            enterprise_id,
            now,
        )
        return DeadlineScanResult(
            tuple(str(row["id"]) for row in timed_out),
            tuple(str(row["id"]) for row in cancellation),
        )

    @staticmethod
    async def _activate_next_head(
        connection: asyncpg.Connection,
        enterprise_id: uuid.UUID,
        session_id: uuid.UUID,
        now: datetime,
    ) -> None:
        await connection.execute(
            "UPDATE enterprise_agent_sessions"
            " SET active_task_id = NULL,"
            " ready_ticket = CASE"
            "   WHEN EXISTS("
            "     SELECT 1 FROM enterprise_agent_tasks t"
            "     WHERE t.enterprise_id = $1 AND t.session_id = $2 AND t.state = 'queued'"
            "   ) THEN nextval('enterprise_ready_ticket_sequence')"
            "   ELSE NULL END,"
            " updated_at = $3"
            " WHERE enterprise_id = $1 AND id = $2",
            enterprise_id,
            session_id,
            now,
        )

    @staticmethod
    async def _load_instance_capacity(
        connection: asyncpg.Connection, enterprise_id: uuid.UUID
    ) -> list[_InstanceCapacity]:
        rows = await connection.fetch(
            "SELECT i.id, i.cluster_id, i.ordinal, i.boot_id, i.admission_state, i.state,"
            " i.observed_at, c.max_baton_processes,"
            " (SELECT COUNT(*) FROM enterprise_agent_tasks t"
            "   WHERE t.enterprise_id = i.enterprise_id AND t.instance_id = i.id"
            "     AND t.admitted) AS admitted_turns,"
            " (SELECT COUNT(*) FROM enterprise_agent_sessions s"
            "   WHERE s.enterprise_id = i.enterprise_id AND s.home_instance_id = i.id)"
            "   AS bound_sessions"
            " FROM enterprise_runtime_instances i"
            " JOIN enterprise_runtime_clusters c"
            "   ON c.enterprise_id = i.enterprise_id AND c.id = i.cluster_id"
            " WHERE i.enterprise_id = $1 FOR UPDATE OF i",
            enterprise_id,
        )
        return [
            _InstanceCapacity(
                id=row["id"],
                cluster_id=row["cluster_id"],
                ordinal=int(row["ordinal"]),
                boot_id=row["boot_id"],
                admission_state=row["admission_state"],
                state=row["state"],
                observed_at=row["observed_at"],
                maximum=int(row["max_baton_processes"]),
                admitted=int(row["admitted_turns"]),
                bound_sessions=int(row["bound_sessions"]),
            )
            for row in rows
        ]

    @staticmethod
    def _select_instance(
        candidate: asyncpg.Record,
        instances: list[_InstanceCapacity],
        by_id: dict[uuid.UUID, _InstanceCapacity],
        now: datetime,
    ) -> _InstanceCapacity | None:
        fixed_id = candidate["owner_instance_id"] or candidate["home_instance_id"]
        if fixed_id is not None:
            fixed = by_id.get(fixed_id)
            if (
                fixed is None
                or fixed.cluster_id != candidate["cluster_id"]
                or not fixed.can_admit(now)
            ):
                return None
            if (
                candidate["owner_instance_id"] is not None
                and candidate["owner_boot_id"] != fixed.boot_id
            ):
                return None
            return fixed

        eligible = [
            item
            for item in instances
            if item.cluster_id == candidate["cluster_id"] and item.can_admit(now)
        ]
        if not eligible:
            return None
        return min(
            eligible,
            key=lambda item: (
                Fraction(item.admitted, item.maximum),
                item.bound_sessions,
                item.ordinal,
            ),
        )

    @staticmethod
    async def _lock_enterprise(connection: asyncpg.Connection, enterprise_id: uuid.UUID) -> None:
        await connection.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))",
            str(enterprise_id),
        )

    @staticmethod
    async def _try_lock_enterprise(
        connection: asyncpg.Connection, enterprise_id: uuid.UUID
    ) -> bool:
        return bool(
            await connection.fetchval(
                "SELECT pg_try_advisory_xact_lock(hashtextextended($1::text, 0))",
                str(enterprise_id),
            )
        )
