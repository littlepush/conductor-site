"""Persistent enterprise task queue and turn admission scheduling."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from fractions import Fraction
from typing import Literal

import asyncpg

from conductor_service.db import Database

_OBSERVATION_MAX_AGE = timedelta(seconds=10)
_TERMINAL_STATES = frozenset({"completed", "failed", "cancelled", "timed_out", "incomplete"})
_CONFIRMED_OPERATION_STATES = frozenset(
    {"accepted", "running", "waiting_input", "runtime_unconfirmed", "cancelling"}
)

logger = logging.getLogger(__name__)


class SessionStateUnavailableError(Exception):
    """A session cannot accept tasks until its persisted execution state is restored."""

    code = "session_state_unavailable"
    http_status = 409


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


@dataclass(frozen=True)
class RuntimeOperation:
    operation_id: str
    site_session_id: str | None
    session_seq: int | None
    session_id: str | None
    turn_id: str | None
    state: str
    boot_id: str
    owner_epoch: int | None
    ever_spawned: bool
    processes_reaped: bool
    phase: str | None
    checkpoint_generation: str | None
    waiting: dict[str, object] | None
    response: str | None
    error_code: str | None
    error_message: str | None
    updated_at: datetime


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

    async def run(self, *, poll_interval: float = 1.0) -> None:
        """Run database scheduling and deadline checks until cancelled."""
        while True:
            try:
                await self.run_once(datetime.now(UTC))
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("enterprise scheduler iteration failed")
            await asyncio.sleep(poll_interval)

    async def run_once(self, now: datetime) -> list[TurnReservation]:
        """Process every enterprise with ready sessions or expired tasks once."""
        rows = await self._db.pool.fetch(
            "SELECT enterprise_id FROM enterprise_agent_sessions"
            " WHERE ready_ticket IS NOT NULL"
            " UNION"
            " SELECT enterprise_id FROM enterprise_agent_tasks"
            " WHERE deadline_at <= $1"
            "   AND state NOT IN ('completed', 'failed', 'cancelled', 'timed_out', 'incomplete')",
            now,
        )
        reservations: list[TurnReservation] = []
        for row in rows:
            reservations.extend(await self.reserve_ready_turns(str(row["enterprise_id"]), now))
        return reservations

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
            "SELECT next_seq, active_task_id, ready_ticket, blocked_reason"
            " FROM enterprise_agent_sessions"
            " WHERE enterprise_id = $1 AND id = $2 FOR UPDATE",
            enterprise_uuid,
            session_uuid,
        )
        if session is None:
            return None
        if session["blocked_reason"] == SessionStateUnavailableError.code:
            raise SessionStateUnavailableError("session state is unavailable")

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
            "     AND blocked_reason IS NULL"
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
                " s.checkpoint_generation, s.checkpoint_manifest_sha256,"
                " t.id AS task_id, t.session_seq,"
                " EXISTS("
                "   SELECT 1 FROM enterprise_agent_tasks history"
                "   WHERE history.enterprise_id = s.enterprise_id"
                "     AND history.session_id = s.id AND history.ever_spawned"
                " ) AS has_execution_history"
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
                    " SET home_instance_id = $3,"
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
                old_home = by_id.get(candidate["home_instance_id"])
                if old_home is not None and old_home.id != instance.id:
                    old_home.bound_sessions -= 1
                if candidate["home_instance_id"] != instance.id:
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

    async def record_runtime_operation(
        self,
        *,
        enterprise_id: str,
        task_id: str,
        instance_id: str,
        expected_boot_id: str,
        expected_owner_epoch: int,
        operation: RuntimeOperation,
        now: datetime,
    ) -> bool:
        """Persist one verified private runtime observation without releasing uncertain work."""
        if operation.operation_id != task_id:
            return False
        cancel_only = bool(
            operation.state == "cancelled"
            and operation.site_session_id is None
            and operation.session_seq is None
            and operation.owner_epoch is None
            and not operation.ever_spawned
            and operation.processes_reaped
        )
        if operation.boot_id != expected_boot_id or (
            not cancel_only and operation.owner_epoch != expected_owner_epoch
        ):
            return False
        if operation.state not in {
            "accepted",
            "running",
            "waiting_input",
            "checkpointing",
            "completed",
            "failed",
            "cancelled",
            "incomplete",
        }:
            return False

        enterprise_uuid = uuid.UUID(enterprise_id)
        task_uuid = uuid.UUID(task_id)
        instance_uuid = uuid.UUID(instance_id)
        boot_uuid = uuid.UUID(expected_boot_id)
        async with self._db.pool.acquire() as connection, connection.transaction():
            await self._lock_enterprise(connection, enterprise_uuid)
            row = await connection.fetchrow(
                "SELECT t.session_id, t.session_seq, t.instance_id,"
                " t.owner_epoch AS task_owner_epoch, t.admitted, t.state AS task_state,"
                " t.terminal_target, t.accepted_boot_id, t.podium_turn_id,"
                " t.podium_updated_at,"
                " s.active_task_id, s.owner_instance_id, s.owner_boot_id,"
                " s.owner_epoch AS session_owner_epoch, s.podium_session_id,"
                " s.checkpoint_generation, s.checkpoint_manifest_sha256,"
                " s.checkpoint_bindings, i.admission_state"
                " FROM enterprise_agent_tasks t"
                " JOIN enterprise_agent_sessions s"
                "   ON s.enterprise_id = t.enterprise_id AND s.id = t.session_id"
                " JOIN enterprise_runtime_instances i"
                "   ON i.enterprise_id = t.enterprise_id AND i.id = t.instance_id"
                " WHERE t.enterprise_id = $1 AND t.id = $2 FOR UPDATE OF t, s, i",
                enterprise_uuid,
                task_uuid,
            )
            if (
                row is None
                or not row["admitted"]
                or row["active_task_id"] != task_uuid
                or row["instance_id"] != instance_uuid
                or row["task_owner_epoch"] != expected_owner_epoch
                or row["owner_instance_id"] != instance_uuid
                or row["owner_boot_id"] != boot_uuid
                or row["session_owner_epoch"] != expected_owner_epoch
                or (
                    not cancel_only
                    and (
                        operation.site_session_id != str(row["session_id"])
                        or operation.session_seq != row["session_seq"]
                    )
                )
                or (cancel_only and row["terminal_target"] is None)
            ):
                return False
            if operation.session_id is not None and row["podium_session_id"] not in (
                None,
                operation.session_id,
            ):
                return False
            if (
                row["podium_updated_at"] is not None
                and operation.updated_at < row["podium_updated_at"]
            ):
                return True

            if operation.state in _TERMINAL_STATES - {"timed_out"}:
                if not operation.processes_reaped:
                    return False
                # Managed Podium commits this Site session pointer in the same shared
                # PostgreSQL transaction that makes its terminal operation observable.
                checkpoint_available = bool(
                    row["checkpoint_generation"] is not None
                    and self._valid_checkpoint_manifest(row["checkpoint_manifest_sha256"])
                )
                if (
                    operation.ever_spawned
                    and operation.state != "incomplete"
                    and (
                        operation.checkpoint_generation is None
                        or operation.checkpoint_generation != str(row["checkpoint_generation"])
                        or not checkpoint_available
                    )
                ):
                    return False
                if (
                    operation.state == "incomplete"
                    and operation.ever_spawned
                    and operation.checkpoint_generation is not None
                    and operation.checkpoint_generation != str(row["checkpoint_generation"])
                ):
                    return False
                public_state = operation.state
                if operation.state == "cancelled" and operation.error_code == "deadline_exceeded":
                    public_state = "timed_out"
                block_session = bool(
                    operation.state == "incomplete"
                    and operation.ever_spawned
                    and not checkpoint_available
                )
                await connection.execute(
                    "UPDATE enterprise_agent_tasks"
                    " SET state = $3, admitted = false, accepted_boot_id = $4,"
                    " podium_session_id = COALESCE($5, podium_session_id),"
                    " podium_turn_id = COALESCE($6, podium_turn_id),"
                    " ever_spawned = $7, processes_reaped = true, phase = NULL,"
                    " response = $8, waiting = NULL, error_code = $9, error_message = $10,"
                    " observed_at = $11, finished_at = $11, updated_at = $11,"
                    " podium_updated_at = $12,"
                    " dispatch_claim_id = NULL, dispatch_claim_until = NULL"
                    " WHERE enterprise_id = $1 AND id = $2",
                    enterprise_uuid,
                    task_uuid,
                    public_state,
                    boot_uuid,
                    operation.session_id,
                    operation.turn_id or row["podium_turn_id"],
                    operation.ever_spawned,
                    operation.response,
                    operation.error_code,
                    operation.error_message,
                    now,
                    operation.updated_at,
                )
                if operation.session_id is not None and row["podium_session_id"] is None:
                    await connection.execute(
                        "UPDATE enterprise_agent_sessions SET podium_session_id = $3, updated_at = $4"
                        " WHERE enterprise_id = $1 AND id = $2",
                        enterprise_uuid,
                        row["session_id"],
                        operation.session_id,
                        now,
                    )
                await self._activate_next_head(
                    connection,
                    enterprise_uuid,
                    row["session_id"],
                    now,
                    release_owner=row["admission_state"] in {"draining", "stopped"},
                    blocked_reason="session_state_unavailable" if block_session else None,
                )
                return True

            public_state = operation.state
            phase = operation.phase
            if operation.state == "checkpointing":
                public_state = "running"
                phase = "checkpointing"
            if row["terminal_target"] is not None:
                public_state = "cancelling"
            waiting = self._runtime_waiting(operation)
            if operation.state == "waiting_input" and waiting is None:
                return False
            await connection.execute(
                "UPDATE enterprise_agent_tasks"
                " SET state = $3, accepted_boot_id = $4,"
                " podium_session_id = COALESCE($5, podium_session_id),"
                " podium_turn_id = COALESCE($6, podium_turn_id),"
                " ever_spawned = $7, processes_reaped = $8,"
                " phase = $9, waiting = $10, response = $11,"
                " error_code = CASE WHEN terminal_target IS NULL THEN $12 ELSE error_code END,"
                " error_message = CASE WHEN terminal_target IS NULL THEN $13 ELSE error_message END,"
                " observed_at = $14, updated_at = $14,"
                " podium_updated_at = $15,"
                " started_at = CASE WHEN $3 IN ('running', 'waiting_input')"
                "   THEN COALESCE(started_at, $14) ELSE started_at END,"
                " dispatch_claim_id = NULL, dispatch_claim_until = NULL"
                " WHERE enterprise_id = $1 AND id = $2",
                enterprise_uuid,
                task_uuid,
                public_state,
                boot_uuid,
                operation.session_id,
                operation.turn_id,
                operation.ever_spawned,
                operation.processes_reaped,
                phase,
                json.dumps(waiting, ensure_ascii=False, separators=(",", ":"))
                if waiting is not None
                else None,
                operation.response,
                operation.error_code,
                operation.error_message,
                now,
                operation.updated_at,
            )
            if operation.session_id is not None and row["podium_session_id"] is None:
                await connection.execute(
                    "UPDATE enterprise_agent_sessions SET podium_session_id = $3, updated_at = $4"
                    " WHERE enterprise_id = $1 AND id = $2",
                    enterprise_uuid,
                    row["session_id"],
                    operation.session_id,
                    now,
                )
            return True

    async def confirm_session_owner_stopped(
        self,
        *,
        enterprise_id: str,
        session_id: str,
        instance_id: str,
        boot_id: str,
        now: datetime,
    ) -> bool:
        """Release ownership after the resource checker confirms the old boot stopped."""
        enterprise_uuid = uuid.UUID(enterprise_id)
        session_uuid = uuid.UUID(session_id)
        instance_uuid = uuid.UUID(instance_id)
        boot_uuid = uuid.UUID(boot_id)
        async with self._db.pool.acquire() as connection, connection.transaction():
            await self._lock_enterprise(connection, enterprise_uuid)
            session = await connection.fetchrow(
                "SELECT s.owner_instance_id, s.owner_boot_id, s.active_task_id, s.owner_epoch,"
                " checkpoint_generation, checkpoint_manifest_sha256,"
                " i.confirmed_stopped_boot_id, i.confirmed_stopped_at,"
                " EXISTS("
                "   SELECT 1 FROM enterprise_agent_tasks history"
                "   WHERE history.enterprise_id = s.enterprise_id"
                "     AND history.session_id = s.id AND history.ever_spawned"
                " ) AS has_execution_history"
                " FROM enterprise_agent_sessions s"
                " JOIN enterprise_runtime_instances i"
                "   ON i.enterprise_id = s.enterprise_id AND i.id = s.owner_instance_id"
                " WHERE s.enterprise_id = $1 AND s.id = $2 FOR UPDATE OF s, i",
                enterprise_uuid,
                session_uuid,
            )
            if (
                session is None
                or session["active_task_id"] is not None
                or session["owner_instance_id"] != instance_uuid
                or session["owner_boot_id"] != boot_uuid
                or session["confirmed_stopped_boot_id"] != boot_uuid
                or session["confirmed_stopped_at"] is None
                or not self._checkpoint_available(session)
            ):
                return False
            await connection.execute(
                "UPDATE enterprise_agent_sessions"
                " SET owner_instance_id = NULL, owner_boot_id = NULL,"
                " owner_epoch = owner_epoch + 1, updated_at = $3"
                " WHERE enterprise_id = $1 AND id = $2",
                enterprise_uuid,
                session_uuid,
                now,
            )
            return True

    async def record_instance_boot_stopped(
        self,
        *,
        enterprise_id: str,
        instance_id: str,
        boot_id: str,
        confirmed_at: datetime,
    ) -> bool:
        """Persist a resource checker's independent confirmation that one boot stopped."""
        enterprise_uuid = uuid.UUID(enterprise_id)
        instance_uuid = uuid.UUID(instance_id)
        boot_uuid = uuid.UUID(boot_id)
        async with self._db.pool.acquire() as connection, connection.transaction():
            await self._lock_enterprise(connection, enterprise_uuid)
            updated = await connection.fetchval(
                "UPDATE enterprise_runtime_instances"
                " SET confirmed_stopped_boot_id = $3, confirmed_stopped_at = $4, updated_at = $4"
                " WHERE enterprise_id = $1 AND id = $2"
                "   AND (boot_id IS DISTINCT FROM $3 OR admission_state = 'stopped')"
                "   AND EXISTS("
                "     SELECT 1 FROM enterprise_agent_sessions s"
                "     WHERE s.enterprise_id = $1 AND s.owner_instance_id = $2"
                "       AND s.owner_boot_id = $3"
                "   )"
                " RETURNING id",
                enterprise_uuid,
                instance_uuid,
                boot_uuid,
                confirmed_at,
            )
            return updated is not None

    async def finish_confirmed_task(
        self,
        *,
        enterprise_id: str,
        task_id: str,
        instance_id: str,
        boot_id: str,
        owner_epoch: int,
        state: Literal["completed", "failed", "cancelled", "timed_out", "incomplete"],
        processes_reaped: bool,
        now: datetime,
        error_code: str | None = None,
        error_message: str | None = None,
        checkpoint_generation: str | None = None,
        checkpoint_manifest_sha256: str | None = None,
        checkpoint_bindings: list[dict[str, object]] | None = None,
    ) -> bool:
        """Commit a confirmed terminal result after runtime cleanup and checkpoint checks."""
        if state not in _TERMINAL_STATES:
            raise ValueError("state must be terminal")
        if not processes_reaped:
            return False
        checkpoint_uuid = uuid.UUID(checkpoint_generation) if checkpoint_generation else None
        if (checkpoint_uuid is None) != (checkpoint_manifest_sha256 is None):
            raise ValueError("checkpoint generation and manifest digest must be provided together")
        if checkpoint_manifest_sha256 is not None and not self._valid_checkpoint_manifest(
            checkpoint_manifest_sha256
        ):
            raise ValueError("checkpoint manifest digest must be lowercase hexadecimal SHA-256")
        enterprise_uuid = uuid.UUID(enterprise_id)
        task_uuid = uuid.UUID(task_id)
        instance_uuid = uuid.UUID(instance_id)
        boot_uuid = uuid.UUID(boot_id)
        async with self._db.pool.acquire() as connection, connection.transaction():
            await self._lock_enterprise(connection, enterprise_uuid)
            row = await connection.fetchrow(
                "SELECT t.session_id, t.instance_id, t.owner_epoch AS task_owner_epoch,"
                " t.admitted, t.state AS task_state, t.accepted_boot_id, t.ever_spawned,"
                " s.active_task_id, s.owner_instance_id, s.owner_boot_id,"
                " s.owner_epoch AS session_owner_epoch, s.checkpoint_generation,"
                " s.checkpoint_manifest_sha256, i.admission_state"
                " FROM enterprise_agent_tasks t"
                " JOIN enterprise_agent_sessions s"
                "   ON s.enterprise_id = t.enterprise_id AND s.id = t.session_id"
                " JOIN enterprise_runtime_instances i"
                "   ON i.enterprise_id = t.enterprise_id AND i.id = t.instance_id"
                " WHERE t.enterprise_id = $1 AND t.id = $2 FOR UPDATE OF t, s, i",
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
                or row["task_state"] not in _CONFIRMED_OPERATION_STATES
                or row["accepted_boot_id"] != boot_uuid
            ):
                return False
            new_checkpoint_available = bool(
                checkpoint_uuid is not None
                and checkpoint_uuid != row["checkpoint_generation"]
                and self._valid_checkpoint_manifest(checkpoint_manifest_sha256)
            )
            existing_checkpoint_available = bool(
                row["checkpoint_generation"] is not None
                and self._valid_checkpoint_manifest(row["checkpoint_manifest_sha256"])
            )
            if row["ever_spawned"]:
                if checkpoint_uuid is not None and not new_checkpoint_available:
                    return False
                if state != "incomplete" and not new_checkpoint_available:
                    return False
            block_session = bool(
                state == "incomplete"
                and row["ever_spawned"]
                and not (new_checkpoint_available or existing_checkpoint_available)
            )
            if checkpoint_uuid is not None:
                await connection.execute(
                    "UPDATE enterprise_agent_sessions"
                    " SET checkpoint_generation = $3, checkpoint_manifest_sha256 = $4,"
                    " checkpoint_bindings = $5, updated_at = $6"
                    " WHERE enterprise_id = $1 AND id = $2",
                    enterprise_uuid,
                    row["session_id"],
                    checkpoint_uuid,
                    checkpoint_manifest_sha256,
                    json.dumps(checkpoint_bindings or [], separators=(",", ":")),
                    now,
                )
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
            await self._activate_next_head(
                connection,
                enterprise_uuid,
                row["session_id"],
                now,
                release_owner=row["admission_state"] in {"draining", "stopped"},
                blocked_reason="session_state_unavailable" if block_session else None,
            )
            return True

    @staticmethod
    def _runtime_waiting(operation: RuntimeOperation) -> dict[str, object] | None:
        if operation.state != "waiting_input" or operation.waiting is None:
            return None
        waiting = dict(operation.waiting)
        token = waiting.get("token")
        try:
            revision = str(uuid.UUID(str(token)))
        except (TypeError, ValueError, AttributeError):
            return None
        options = waiting.get("options", [])
        questions = waiting.get("questions", [])
        if (
            not isinstance(options, list)
            or any(not isinstance(option, str) for option in options)
            or not isinstance(questions, list)
        ):
            return None
        normalized_questions: list[dict[str, object]] = []
        for question in questions:
            if not isinstance(question, dict):
                return None
            question_options = question.get("options", [])
            if not isinstance(question_options, list) or any(
                not isinstance(option, str) for option in question_options
            ):
                return None
            normalized_questions.append(
                {
                    "title": question.get("header", "")
                    if isinstance(question.get("header", ""), str)
                    else "",
                    "description": question.get("question", "")
                    if isinstance(question.get("question", ""), str)
                    else "",
                    "options": question_options,
                    "multi_select": question.get("multiSelect", False) is True,
                }
            )
        normalized: dict[str, object] = {
            "token": revision,
            "kind": waiting.get("kind", "") if isinstance(waiting.get("kind", ""), str) else "",
            "title": waiting.get("title", "") if isinstance(waiting.get("title", ""), str) else "",
            "description": waiting.get("description", "")
            if isinstance(waiting.get("description", ""), str)
            else "",
            "options": options,
            "questions": normalized_questions,
            "podium_waiting_revision": revision,
        }
        if isinstance(waiting.get("job_id"), str):
            normalized["job_id"] = waiting["job_id"]
        return normalized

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
        *,
        release_owner: bool = False,
        blocked_reason: str | None = None,
    ) -> None:
        await connection.execute(
            "UPDATE enterprise_agent_sessions"
            " SET active_task_id = NULL,"
            " owner_instance_id = CASE WHEN $4 THEN NULL ELSE owner_instance_id END,"
            " owner_boot_id = CASE WHEN $4 THEN NULL ELSE owner_boot_id END,"
            " owner_epoch = owner_epoch + CASE WHEN $4 THEN 1 ELSE 0 END,"
            " blocked_reason = COALESCE($5, blocked_reason),"
            " ready_ticket = CASE"
            "   WHEN COALESCE($5, blocked_reason) IS NULL AND EXISTS("
            "     SELECT 1 FROM enterprise_agent_tasks t"
            "     WHERE t.enterprise_id = $1 AND t.session_id = $2 AND t.state = 'queued'"
            "   ) THEN nextval('enterprise_ready_ticket_sequence')"
            "   ELSE NULL END,"
            " updated_at = $3"
            " WHERE enterprise_id = $1 AND id = $2",
            enterprise_id,
            session_id,
            now,
            release_owner,
            blocked_reason,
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
        if not EnterpriseScheduler._checkpoint_available(candidate):
            return None

        owner_id = candidate["owner_instance_id"]
        home_id = candidate["home_instance_id"]
        owner = by_id.get(owner_id)
        if owner_id is not None:
            if owner is None or owner.cluster_id != candidate["cluster_id"]:
                return None
            if candidate["owner_boot_id"] != owner.boot_id:
                return None
            if owner.can_admit(now):
                return owner
            return None
        elif home_id is not None:
            home = by_id.get(home_id)
            if home is None or home.cluster_id != candidate["cluster_id"]:
                return None
            if home.can_admit(now):
                return home
            if home.admission_state not in {"draining", "stopped"}:
                return None

        eligible = [
            item
            for item in instances
            if item.cluster_id == candidate["cluster_id"]
            and item.id != owner_id
            and item.can_admit(now)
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
    def _checkpoint_available(session: asyncpg.Record) -> bool:
        return bool(
            not session["has_execution_history"]
            or (
                session["checkpoint_generation"] is not None
                and EnterpriseScheduler._valid_checkpoint_manifest(
                    session["checkpoint_manifest_sha256"]
                )
            )
        )

    @staticmethod
    def _valid_checkpoint_manifest(value: object) -> bool:
        return bool(
            isinstance(value, str)
            and len(value) == 64
            and all(character in "0123456789abcdef" for character in value)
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
