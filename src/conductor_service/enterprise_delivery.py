"""Durable delivery and observation of enterprise tasks on managed Podium instances."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import PurePosixPath
from typing import Any, Literal

import aiohttp
import asyncpg

from conductor_service.db import Database
from conductor_service.enterprise_resources import ResourceReconcileError
from conductor_service.enterprise_scheduler import EnterpriseScheduler, RuntimeOperation
from conductor_service.enterprise_store import EndpointSnapshot, EnterpriseStore

logger = logging.getLogger(__name__)

_CLAIM_LIFETIME = timedelta(seconds=15)
_CLAIM_RENEWAL_SECONDS = 5.0
_MAX_OBSERVATION_TARGETS = 1000
_TERMINAL_STATES = frozenset({"completed", "failed", "cancelled", "timed_out", "incomplete"})


@dataclass(frozen=True)
class ManagedInstanceConnection:
    base_url: str
    token: str = field(repr=False)


ManagedInstanceResolver = Callable[[str, str], Awaitable[ManagedInstanceConnection | None]]


class ManagedApiError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class ManagedPodiumClient:
    """Call one instance's private managed API with bounded connection and request time."""

    def __init__(self, session: aiohttp.ClientSession | None = None) -> None:
        self._session = session
        self._owns_session = session is None

    async def close(self) -> None:
        if self._owns_session and self._session is not None:
            await self._session.close()
            self._session = None

    async def get_task(
        self,
        connection: ManagedInstanceConnection,
        operation_id: str,
        boot_id: str,
    ) -> RuntimeOperation:
        body = await self._request(
            "GET",
            connection,
            f"/api/managed/v1/tasks/{operation_id}",
            boot_id=boot_id,
        )
        return _operation(body)

    async def put_task(
        self,
        connection: ManagedInstanceConnection,
        operation_id: str,
        boot_id: str,
        owner_epoch: int,
        body: dict[str, object],
    ) -> RuntimeOperation:
        result = await self._request(
            "PUT",
            connection,
            f"/api/managed/v1/tasks/{operation_id}",
            boot_id=boot_id,
            owner_epoch=owner_epoch,
            body=body,
        )
        return _operation(result)

    async def cancel_task(
        self,
        connection: ManagedInstanceConnection,
        operation_id: str,
        boot_id: str,
        reason: Literal["user_cancelled", "deadline_exceeded"],
    ) -> RuntimeOperation:
        result = await self._request(
            "DELETE",
            connection,
            f"/api/managed/v1/tasks/{operation_id}",
            boot_id=boot_id,
            headers={"X-Podium-Cancel-Reason": reason},
        )
        return _operation(result)

    async def answer_task(
        self,
        connection: ManagedInstanceConnection,
        operation_id: str,
        boot_id: str,
        owner_epoch: int,
        body: dict[str, object],
    ) -> RuntimeOperation:
        result = await self._request(
            "POST",
            connection,
            f"/api/managed/v1/tasks/{operation_id}/answers",
            boot_id=boot_id,
            owner_epoch=owner_epoch,
            body=body,
        )
        return _operation(result)

    async def _request(
        self,
        method: str,
        connection: ManagedInstanceConnection,
        path: str,
        *,
        boot_id: str,
        owner_epoch: int | None = None,
        body: dict[str, object] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        if self._session is None:
            timeout = aiohttp.ClientTimeout(total=10, connect=2)
            connector = aiohttp.TCPConnector(limit=_MAX_OBSERVATION_TARGETS)
            self._session = aiohttp.ClientSession(
                timeout=timeout, connector=connector, raise_for_status=False
            )
        request_headers = {
            "Authorization": f"Bearer {connection.token}",
            "X-Podium-Boot-ID": boot_id,
        }
        if owner_epoch is not None:
            request_headers["X-Podium-Session-Epoch"] = str(owner_epoch)
        if headers:
            request_headers.update(headers)
        url = f"{connection.base_url.rstrip('/')}{path}"
        async with self._session.request(
            method, url, headers=request_headers, json=body, allow_redirects=False
        ) as response:
            try:
                payload = await response.json(content_type=None)
            except (aiohttp.ContentTypeError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise ManagedApiError(
                    response.status, "invalid_response", "invalid runtime response"
                ) from exc
            if not isinstance(payload, dict):
                raise ManagedApiError(
                    response.status, "invalid_response", "invalid runtime response"
                )
            if response.status < 200 or response.status >= 300:
                error = payload.get("error")
                code = error.get("code") if isinstance(error, dict) else "runtime_error"
                message = (
                    error.get("message") if isinstance(error, dict) else "runtime request failed"
                )
                raise ManagedApiError(
                    response.status,
                    str(code) if isinstance(code, str) else "runtime_error",
                    str(message) if isinstance(message, str) else "runtime request failed",
                )
            return payload


@dataclass(frozen=True)
class DispatchClaim:
    enterprise_id: str
    task_id: str
    instance_id: str
    claim_id: str


@dataclass(frozen=True)
class DeliveryContext:
    enterprise_id: str
    task_id: str
    session_id: str
    session_seq: int
    instance_id: str
    boot_id: str
    owner_epoch: int
    podium_session_id: str | None
    provider: str
    model: str
    endpoint_snapshot: dict[str, object]
    encrypted_api_key: bytes
    workspace: dict[str, object]
    request_body: dict[str, object]
    deadline_at: datetime
    terminal_target: str | None


@dataclass(frozen=True)
class PendingAnswer:
    enterprise_id: str
    answer_id: str
    task_id: str
    instance_id: str
    boot_id: str
    owner_epoch: int
    waiting_revision: str
    answer: dict[str, object]


class EnterpriseDelivery:
    """Coordinate idempotent private delivery while Site remains the durable query source."""

    def __init__(
        self,
        database: Database,
        store: EnterpriseStore,
        scheduler: EnterpriseScheduler,
        client: ManagedPodiumClient,
        resolve_instance: ManagedInstanceResolver,
    ) -> None:
        self._db = database
        self._store = store
        self._scheduler = scheduler
        self._client = client
        self._resolve_instance = resolve_instance

    async def run(self, *, poll_interval: float = 2.0) -> None:
        rounds: set[asyncio.Task[None]] = set()
        try:
            while True:
                for finished in {task for task in rounds if task.done()}:
                    rounds.remove(finished)
                    try:
                        finished.result()
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        logger.exception("enterprise delivery iteration failed")
                round_task = asyncio.create_task(
                    self.run_once(datetime.now(UTC)), name="enterprise-delivery-round"
                )
                rounds.add(round_task)
                await asyncio.sleep(poll_interval)
        finally:
            for task in rounds:
                task.cancel()
            await asyncio.gather(*rounds, return_exceptions=True)

    async def run_once(self, now: datetime) -> None:
        claims = await self.claim_dispatches(now)
        await asyncio.gather(*(self._deliver_claim(claim) for claim in claims))
        claimed_task_ids = {claim.task_id for claim in claims}
        observations = await self._observation_targets(claimed_task_ids)
        await asyncio.gather(*(self._observe_context(context) for context in observations))
        await self._reconcile_answer_results()
        answers = await self._pending_answers()
        await asyncio.gather(*(self._deliver_answer(answer) for answer in answers))

    async def claim_dispatches(self, now: datetime, *, limit: int = 100) -> list[DispatchClaim]:
        if not 1 <= limit <= 100:
            raise ValueError("claim limit must be between 1 and 100")
        claim_until = now + _CLAIM_LIFETIME
        async with self._db.pool.acquire() as connection, connection.transaction():
            rows = await connection.fetch(
                "SELECT enterprise_id, id, instance_id"
                " FROM enterprise_agent_tasks"
                " WHERE admitted AND accepted_boot_id IS NULL"
                "   AND state IN ('dispatching', 'runtime_unconfirmed')"
                "   AND (dispatch_claim_until IS NULL OR dispatch_claim_until <= $1)"
                " ORDER BY updated_at, id FOR UPDATE SKIP LOCKED LIMIT $2",
                now,
                limit,
            )
            claims: list[DispatchClaim] = []
            for row in rows:
                claim_id = uuid.uuid4()
                updated = await connection.fetchval(
                    "UPDATE enterprise_agent_tasks"
                    " SET dispatch_claim_id = $3, dispatch_claim_until = $4"
                    " WHERE enterprise_id = $1 AND id = $2 AND admitted RETURNING id",
                    row["enterprise_id"],
                    row["id"],
                    claim_id,
                    claim_until,
                )
                if updated is not None:
                    claims.append(
                        DispatchClaim(
                            str(row["enterprise_id"]),
                            str(row["id"]),
                            str(row["instance_id"]),
                            str(claim_id),
                        )
                    )
            return claims

    async def request_cancel(
        self,
        *,
        enterprise_id: str,
        task_id: str,
        reason: Literal["user_cancelled", "deadline_exceeded"],
        now: datetime,
    ) -> str | None:
        enterprise_uuid = uuid.UUID(enterprise_id)
        task_uuid = uuid.UUID(task_id)
        target = "timed_out" if reason == "deadline_exceeded" else "cancelled"
        async with self._db.pool.acquire() as connection, connection.transaction():
            await EnterpriseScheduler._lock_enterprise(connection, enterprise_uuid)
            await connection.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                self._task_lock_name(task_uuid),
            )
            row = await connection.fetchrow(
                "SELECT session_id, state, admitted, phase FROM enterprise_agent_tasks"
                " WHERE enterprise_id = $1 AND id = $2 FOR UPDATE",
                enterprise_uuid,
                task_uuid,
            )
            if row is None:
                return None
            if row["state"] in _TERMINAL_STATES:
                return row["state"]
            if row["phase"] == "checkpointing":
                return row["state"]
            if not row["admitted"]:
                await connection.execute(
                    "UPDATE enterprise_agent_tasks"
                    " SET state = $3, terminal_target = $3, processes_reaped = true,"
                    " error_code = $4, error_message = $5, finished_at = $6, updated_at = $6"
                    " WHERE enterprise_id = $1 AND id = $2",
                    enterprise_uuid,
                    task_uuid,
                    target,
                    reason,
                    "task deadline exceeded before admission"
                    if reason == "deadline_exceeded"
                    else "task was cancelled before admission",
                    now,
                )
                await EnterpriseScheduler._activate_next_head(
                    connection, enterprise_uuid, row["session_id"], now
                )
                return target
            await connection.execute(
                "UPDATE enterprise_agent_tasks"
                " SET state = 'cancelling', terminal_target = COALESCE(terminal_target, $3),"
                " cancel_requested_at = COALESCE(cancel_requested_at, $4),"
                " error_code = COALESCE(error_code, $5), updated_at = $4"
                " WHERE enterprise_id = $1 AND id = $2",
                enterprise_uuid,
                task_uuid,
                target,
                now,
                reason,
            )
            return "cancelling"

    async def enqueue_answer(
        self,
        *,
        enterprise_id: str,
        task_id: str,
        answer_id: str,
        waiting_revision: str,
        answer: dict[str, object],
        request_hash: bytes,
        now: datetime,
        connection: asyncpg.Connection | None = None,
    ) -> str:
        if connection is None:
            async with self._db.pool.acquire() as acquired, acquired.transaction():
                return await self.enqueue_answer(
                    enterprise_id=enterprise_id,
                    task_id=task_id,
                    answer_id=answer_id,
                    waiting_revision=waiting_revision,
                    answer=answer,
                    request_hash=request_hash,
                    now=now,
                    connection=acquired,
                )
        enterprise_uuid = uuid.UUID(enterprise_id)
        task_uuid = uuid.UUID(task_id)
        answer_uuid = uuid.UUID(answer_id)
        revision_uuid = uuid.UUID(waiting_revision)
        task = await connection.fetchrow(
            "SELECT state, waiting FROM enterprise_agent_tasks"
            " WHERE enterprise_id = $1 AND id = $2 FOR UPDATE",
            enterprise_uuid,
            task_uuid,
        )
        if task is None:
            return "not_found"
        waiting = _json_object(task["waiting"])
        if (
            task["state"] != "waiting_input"
            or waiting is None
            or waiting.get("podium_waiting_revision") != str(revision_uuid)
        ):
            return "not_waiting"
        await connection.execute(
            "INSERT INTO enterprise_task_answers("
            " enterprise_id, id, task_id, waiting_revision, answer, request_hash,"
            " state, created_at, updated_at)"
            " VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $7)",
            enterprise_uuid,
            answer_uuid,
            task_uuid,
            revision_uuid,
            json.dumps(answer, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
            request_hash,
            now,
        )
        return "pending"

    async def get_task(self, enterprise_id: str, task_id: str) -> asyncpg.Record | None:
        return await self._db.pool.fetchrow(
            "SELECT * FROM enterprise_agent_tasks WHERE enterprise_id = $1 AND id = $2",
            uuid.UUID(enterprise_id),
            uuid.UUID(task_id),
        )

    async def list_tasks(
        self,
        enterprise_id: str,
        *,
        session_id: str | None = None,
        state: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[asyncpg.Record], int]:
        if not 1 <= limit <= 100 or offset < 0:
            raise ValueError("task pagination is invalid")
        enterprise_uuid = uuid.UUID(enterprise_id)
        session_uuid = uuid.UUID(session_id) if session_id is not None else None
        rows = await self._db.pool.fetch(
            "SELECT * FROM enterprise_agent_tasks"
            " WHERE enterprise_id = $1 AND ($2::uuid IS NULL OR session_id = $2)"
            "   AND ($3::text IS NULL OR state = $3)"
            " ORDER BY created_at DESC, id DESC LIMIT $4 OFFSET $5",
            enterprise_uuid,
            session_uuid,
            state,
            limit,
            offset,
        )
        total = await self._db.pool.fetchval(
            "SELECT COUNT(*) FROM enterprise_agent_tasks"
            " WHERE enterprise_id = $1 AND ($2::uuid IS NULL OR session_id = $2)"
            "   AND ($3::text IS NULL OR state = $3)",
            enterprise_uuid,
            session_uuid,
            state,
        )
        return list(rows), int(total)

    async def _deliver_claim(self, claim: DispatchClaim) -> None:
        context = await self._delivery_context(claim.task_id, claim.claim_id)
        if context is None:
            return
        renewal = asyncio.create_task(
            self._renew_claim(claim), name=f"dispatch-claim-{claim.task_id}"
        )
        try:
            connection = await self._resolve_connection(context.enterprise_id, context.instance_id)
            if connection is None:
                await self._mark_unconfirmed(
                    context, "runtime_unreachable", "runtime is unavailable"
                )
                return
            async with self._task_http_lock(context.task_id):
                current = await self._delivery_context(claim.task_id, claim.claim_id)
                if current is None:
                    return
                context = current
                if context.terminal_target is not None:
                    reason: Literal["user_cancelled", "deadline_exceeded"] = (
                        "deadline_exceeded"
                        if context.terminal_target == "timed_out"
                        else "user_cancelled"
                    )
                    operation = await self._client.cancel_task(
                        connection, context.task_id, context.boot_id, reason
                    )
                else:
                    try:
                        operation = await self._client.get_task(
                            connection, context.task_id, context.boot_id
                        )
                    except ManagedApiError as exc:
                        if exc.status != 404:
                            raise
                        operation = await self._client.put_task(
                            connection,
                            context.task_id,
                            context.boot_id,
                            context.owner_epoch,
                            self._task_payload(context),
                        )
                    if operation.state == "accepted" and not operation.ever_spawned:
                        operation = await self._client.put_task(
                            connection,
                            context.task_id,
                            context.boot_id,
                            context.owner_epoch,
                            self._task_payload(context),
                        )
            await self._record(context, operation)
        except (aiohttp.ClientError, TimeoutError, ManagedApiError) as exc:
            code = exc.code if isinstance(exc, ManagedApiError) else "runtime_unreachable"
            await self._mark_unconfirmed(context, code, "runtime operation could not be confirmed")
        except (KeyError, ValueError):
            await self._mark_unconfirmed(
                context,
                "runtime_configuration_invalid",
                "runtime task configuration is invalid",
            )
        finally:
            renewal.cancel()
            with suppress(asyncio.CancelledError):
                await renewal

    async def _observe_context(self, context: DeliveryContext) -> None:
        connection = await self._resolve_connection(context.enterprise_id, context.instance_id)
        if connection is None:
            await self._mark_unconfirmed(context, "runtime_unreachable", "runtime is unavailable")
            return
        try:
            if context.terminal_target is not None:
                reason: Literal["user_cancelled", "deadline_exceeded"] = (
                    "deadline_exceeded"
                    if context.terminal_target == "timed_out"
                    else "user_cancelled"
                )
                operation = await self._client.cancel_task(
                    connection, context.task_id, context.boot_id, reason
                )
            else:
                operation = await self._client.get_task(
                    connection, context.task_id, context.boot_id
                )
            await self._record(context, operation)
        except (aiohttp.ClientError, TimeoutError, ManagedApiError) as exc:
            code = exc.code if isinstance(exc, ManagedApiError) else "runtime_unreachable"
            await self._mark_unconfirmed(context, code, "runtime operation could not be confirmed")

    async def _deliver_answer(self, answer: PendingAnswer) -> None:
        connection = await self._resolve_connection(answer.enterprise_id, answer.instance_id)
        if connection is None:
            return
        try:
            operation = await self._client.answer_task(
                connection,
                answer.task_id,
                answer.boot_id,
                answer.owner_epoch,
                {
                    "answer_id": answer.answer_id,
                    "expected_waiting_revision": answer.waiting_revision,
                    "answer": answer.answer,
                },
            )
        except ManagedApiError as exc:
            if exc.code in {"not_waiting", "answer_conflict"}:
                await self._finish_answer(answer, "rejected", exc.code)
            return
        except (aiohttp.ClientError, TimeoutError):
            return
        context = await self._delivery_context(answer.task_id)
        if context is not None:
            await self._record(context, operation)
        await self._reconcile_answer_result(answer)

    async def _resolve_connection(
        self, enterprise_id: str, instance_id: str
    ) -> ManagedInstanceConnection | None:
        try:
            return await self._resolve_instance(enterprise_id, instance_id)
        except ResourceReconcileError as exc:
            logger.warning(
                "managed instance resolution failed for enterprise %s instance %s: %s",
                enterprise_id,
                instance_id,
                exc.code,
            )
            return None

    async def _record(self, context: DeliveryContext, operation: RuntimeOperation) -> bool:
        recorded = await self._scheduler.record_runtime_operation(
            enterprise_id=context.enterprise_id,
            task_id=context.task_id,
            instance_id=context.instance_id,
            expected_boot_id=context.boot_id,
            expected_owner_epoch=context.owner_epoch,
            operation=operation,
            now=datetime.now(UTC),
        )
        if not recorded:
            await self._mark_unconfirmed(
                context,
                "runtime_response_mismatch",
                "runtime operation did not match the reserved task",
            )
        return recorded

    async def _mark_unconfirmed(self, context: DeliveryContext, code: str, message: str) -> None:
        now = datetime.now(UTC)
        await self._db.pool.execute(
            "UPDATE enterprise_agent_tasks"
            " SET state = CASE WHEN terminal_target IS NULL"
            "   THEN 'runtime_unconfirmed' ELSE 'cancelling' END,"
            " error_code = $3, error_message = $4,"
            " dispatch_claim_id = NULL, dispatch_claim_until = NULL, updated_at = $5"
            " WHERE enterprise_id = $1 AND id = $2 AND admitted"
            "   AND instance_id = $6 AND owner_epoch = $7",
            uuid.UUID(context.enterprise_id),
            uuid.UUID(context.task_id),
            code,
            message,
            now,
            uuid.UUID(context.instance_id),
            context.owner_epoch,
        )

    async def _renew_claim(self, claim: DispatchClaim) -> None:
        while True:
            await asyncio.sleep(_CLAIM_RENEWAL_SECONDS)
            now = datetime.now(UTC)
            updated = await self._db.pool.fetchval(
                "UPDATE enterprise_agent_tasks SET dispatch_claim_until = $4"
                " WHERE enterprise_id = $1 AND id = $2 AND dispatch_claim_id = $3"
                "   AND admitted RETURNING id",
                uuid.UUID(claim.enterprise_id),
                uuid.UUID(claim.task_id),
                uuid.UUID(claim.claim_id),
                now + _CLAIM_LIFETIME,
            )
            if updated is None:
                return

    async def _delivery_context(
        self, task_id: str, claim_id: str | None = None
    ) -> DeliveryContext | None:
        where_claim = " AND t.dispatch_claim_id = $2" if claim_id is not None else ""
        parameters: tuple[object, ...] = (
            (uuid.UUID(task_id), uuid.UUID(claim_id))
            if claim_id is not None
            else (uuid.UUID(task_id),)
        )
        row = await self._db.pool.fetchrow(
            "SELECT t.enterprise_id, t.id, t.session_id, t.session_seq, t.instance_id,"
            " t.owner_epoch, t.request_body, t.deadline_at, t.terminal_target,"
            " s.owner_boot_id, s.podium_session_id, s.provider, s.model,"
            " s.endpoint_snapshot, s.encrypted_api_key, s.workspace"
            " FROM enterprise_agent_tasks t"
            " JOIN enterprise_agent_sessions s"
            "   ON s.enterprise_id = t.enterprise_id AND s.id = t.session_id"
            " WHERE t.id = $1 AND t.admitted" + where_claim,
            *parameters,
        )
        if row is None or row["instance_id"] is None or row["owner_boot_id"] is None:
            return None
        return DeliveryContext(
            enterprise_id=str(row["enterprise_id"]),
            task_id=str(row["id"]),
            session_id=str(row["session_id"]),
            session_seq=int(row["session_seq"]),
            instance_id=str(row["instance_id"]),
            boot_id=str(row["owner_boot_id"]),
            owner_epoch=int(row["owner_epoch"]),
            podium_session_id=row["podium_session_id"],
            provider=row["provider"],
            model=row["model"],
            endpoint_snapshot=_json_object(row["endpoint_snapshot"]) or {},
            encrypted_api_key=bytes(row["encrypted_api_key"]),
            workspace=_json_object(row["workspace"]) or {},
            request_body=_json_object(row["request_body"]) or {},
            deadline_at=row["deadline_at"],
            terminal_target=row["terminal_target"],
        )

    async def _observation_targets(self, excluded_task_ids: set[str]) -> list[DeliveryContext]:
        rows = await self._db.pool.fetch(
            "SELECT id FROM enterprise_agent_tasks"
            " WHERE admitted AND (accepted_boot_id IS NOT NULL OR state = 'cancelling')"
            " ORDER BY observed_at NULLS FIRST, updated_at LIMIT $1",
            _MAX_OBSERVATION_TARGETS,
        )
        result: list[DeliveryContext] = []
        for row in rows:
            if str(row["id"]) in excluded_task_ids:
                continue
            context = await self._delivery_context(str(row["id"]))
            if context is not None:
                result.append(context)
        return result

    async def _pending_answers(self) -> list[PendingAnswer]:
        rows = await self._db.pool.fetch(
            "SELECT a.enterprise_id, a.id AS answer_id, a.task_id, a.waiting_revision,"
            " a.answer, t.instance_id, t.owner_epoch,"
            " COALESCE(s.owner_boot_id, t.accepted_boot_id) AS delivery_boot_id"
            " FROM enterprise_task_answers a"
            " JOIN enterprise_agent_tasks t"
            "   ON t.enterprise_id = a.enterprise_id AND t.id = a.task_id"
            " JOIN enterprise_agent_sessions s"
            "   ON s.enterprise_id = t.enterprise_id AND s.id = t.session_id"
            " WHERE a.state = 'pending' AND t.instance_id IS NOT NULL"
            "   AND t.owner_epoch IS NOT NULL"
            "   AND COALESCE(s.owner_boot_id, t.accepted_boot_id) IS NOT NULL"
            " ORDER BY a.created_at LIMIT 1000"
        )
        return [
            PendingAnswer(
                enterprise_id=str(row["enterprise_id"]),
                answer_id=str(row["answer_id"]),
                task_id=str(row["task_id"]),
                instance_id=str(row["instance_id"]),
                boot_id=str(row["delivery_boot_id"]),
                owner_epoch=int(row["owner_epoch"]),
                waiting_revision=str(row["waiting_revision"]),
                answer=_json_object(row["answer"]) or {},
            )
            for row in rows
        ]

    async def _reconcile_answer_results(self) -> None:
        exists = await self._db.pool.fetchval(
            "SELECT to_regclass('podium_runtime.managed_answers') IS NOT NULL"
        )
        if not exists:
            return
        rows = await self._db.pool.fetch(
            "SELECT a.enterprise_id, a.id, managed.result_json"
            " FROM enterprise_task_answers a"
            " JOIN podium_runtime.managed_answers managed"
            "   ON managed.enterprise_id = a.enterprise_id AND managed.answer_id = a.id"
            " WHERE a.state = 'pending'"
        )
        for row in rows:
            result = _json_object(row["result_json"])
            if result is None or not isinstance(result.get("accepted"), bool):
                continue
            accepted = result["accepted"] is True
            code = result.get("code")
            await self._set_answer_result(
                row["enterprise_id"],
                row["id"],
                accepted=accepted,
                code=code if isinstance(code, str) else None,
            )

    async def _reconcile_answer_result(self, answer: PendingAnswer) -> bool:
        exists = await self._db.pool.fetchval(
            "SELECT to_regclass('podium_runtime.managed_answers') IS NOT NULL"
        )
        if not exists:
            return False
        row = await self._db.pool.fetchrow(
            "SELECT result_json FROM podium_runtime.managed_answers"
            " WHERE enterprise_id = $1 AND answer_id = $2",
            uuid.UUID(answer.enterprise_id),
            uuid.UUID(answer.answer_id),
        )
        result = _json_object(row["result_json"]) if row is not None else None
        if result is None or not isinstance(result.get("accepted"), bool):
            return False
        accepted = result["accepted"] is True
        code = result.get("code")
        await self._set_answer_result(
            uuid.UUID(answer.enterprise_id),
            uuid.UUID(answer.answer_id),
            accepted=accepted,
            code=code if isinstance(code, str) else None,
        )
        return True

    async def _set_answer_result(
        self,
        enterprise_id: uuid.UUID,
        answer_id: uuid.UUID,
        *,
        accepted: bool,
        code: str | None,
    ) -> None:
        await self._db.pool.execute(
            "UPDATE enterprise_task_answers"
            " SET state = $3, result_code = $4, updated_at = $5"
            " WHERE enterprise_id = $1 AND id = $2 AND state = 'pending'",
            enterprise_id,
            answer_id,
            "accepted" if accepted else "rejected",
            code,
            datetime.now(UTC),
        )

    async def _finish_answer(
        self, answer: PendingAnswer, state: Literal["accepted", "rejected"], code: str | None
    ) -> None:
        await self._db.pool.execute(
            "UPDATE enterprise_task_answers SET state = $3, result_code = $4, updated_at = $5"
            " WHERE enterprise_id = $1 AND id = $2 AND state = 'pending'",
            uuid.UUID(answer.enterprise_id),
            uuid.UUID(answer.answer_id),
            state,
            code,
            datetime.now(UTC),
        )

    @asynccontextmanager
    async def _task_http_lock(self, task_id: str):
        task_uuid = uuid.UUID(task_id)
        lock_name = self._task_lock_name(task_uuid)
        async with self._db.pool.acquire() as connection:
            await connection.execute("SELECT pg_advisory_lock(hashtextextended($1, 0))", lock_name)
            try:
                yield
            finally:
                await connection.execute(
                    "SELECT pg_advisory_unlock(hashtextextended($1, 0))", lock_name
                )

    @staticmethod
    def _task_lock_name(task_id: uuid.UUID) -> str:
        return f"enterprise-task-http:{task_id}"

    def _task_payload(self, context: DeliveryContext) -> dict[str, object]:
        snapshot = EndpointSnapshot(context.endpoint_snapshot, context.encrypted_api_key)
        api_key = self._store.decrypt_endpoint_snapshot(context.enterprise_id, snapshot)
        llm = {
            key: context.endpoint_snapshot[key]
            for key in ("endpoint_id", "revision", "auth_mode", "protocol", "base_url")
        }
        llm["api_key"] = api_key
        workspace_kind = context.workspace.get("kind", "private")
        if workspace_kind not in {"private", "shared"}:
            raise ValueError("workspace kind is invalid")
        return {
            "site_session_id": context.session_id,
            "session_seq": context.session_seq,
            "podium_session_id": context.podium_session_id,
            "text": context.request_body["text"],
            "provider": context.provider,
            "model": context.model,
            "agent": context.request_body.get("agent"),
            "thought_level": context.request_body.get("thought_level"),
            "workspace_kind": workspace_kind,
            "workdir": _workspace_path(context.session_id, context.workspace),
            "deadline_at": _timestamp(context.deadline_at),
            "llm": llm,
            "provider_home": f"/run/conductor/sessions/{context.session_id}/provider-home",
        }


def _operation(value: dict[str, Any]) -> RuntimeOperation:
    error = value.get("error")
    if error is not None and not isinstance(error, dict):
        raise ManagedApiError(200, "invalid_response", "invalid runtime operation error")
    waiting = value.get("waiting")
    if waiting is not None and not isinstance(waiting, dict):
        raise ManagedApiError(200, "invalid_response", "invalid runtime waiting value")
    required = ("operation_id", "state", "boot_id", "ever_spawned", "processes_reaped")
    if any(name not in value for name in required):
        raise ManagedApiError(200, "invalid_response", "runtime operation fields are missing")
    try:
        operation_id = str(uuid.UUID(str(value["operation_id"])))
        boot_id = str(uuid.UUID(str(value["boot_id"])))
        site_session_id = (
            str(uuid.UUID(str(value["site_session_id"])))
            if value.get("site_session_id") is not None
            else None
        )
        checkpoint_generation = (
            str(uuid.UUID(str(value["checkpoint_generation"])))
            if value.get("checkpoint_generation") is not None
            else None
        )
        updated_at = datetime.fromisoformat(str(value["updated_at"]).replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ManagedApiError(
            200, "invalid_response", "runtime operation IDs or updated_at are invalid"
        ) from exc
    if updated_at.tzinfo is None:
        raise ManagedApiError(
            200, "invalid_response", "runtime operation updated_at must include a timezone"
        )
    session_seq = value.get("session_seq")
    owner_epoch = value.get("owner_epoch")
    phase = value.get("phase")
    session_id = value.get("session_id")
    turn_id = value.get("turn_id")
    response = value.get("response")
    error_code = error.get("code") if isinstance(error, dict) else None
    error_message = error.get("message") if isinstance(error, dict) else None
    if (
        (
            session_seq is not None
            and (
                isinstance(session_seq, bool) or not isinstance(session_seq, int) or session_seq < 1
            )
        )
        or (
            owner_epoch is not None
            and (
                isinstance(owner_epoch, bool) or not isinstance(owner_epoch, int) or owner_epoch < 0
            )
        )
        or not isinstance(value["state"], str)
        or not isinstance(value["ever_spawned"], bool)
        or not isinstance(value["processes_reaped"], bool)
        or phase not in {None, "restoring", "executing", "checkpointing"}
        or (session_id is not None and not isinstance(session_id, str))
        or (turn_id is not None and not isinstance(turn_id, str))
        or (response is not None and not isinstance(response, str))
        or (error_code is not None and not isinstance(error_code, str))
        or (error_message is not None and not isinstance(error_message, str))
    ):
        raise ManagedApiError(200, "invalid_response", "runtime operation values are invalid")
    return RuntimeOperation(
        operation_id=operation_id,
        site_session_id=site_session_id,
        session_seq=session_seq,
        session_id=session_id,
        turn_id=turn_id,
        state=str(value["state"]),
        boot_id=boot_id,
        owner_epoch=owner_epoch,
        ever_spawned=value["ever_spawned"],
        processes_reaped=value["processes_reaped"],
        phase=phase,
        checkpoint_generation=checkpoint_generation,
        waiting=dict(waiting) if isinstance(waiting, dict) else None,
        response=response,
        error_code=error_code,
        error_message=error_message,
        updated_at=updated_at.astimezone(UTC),
    )


def _workspace_path(session_id: str, workspace: dict[str, object]) -> str:
    if workspace.get("kind", "private") == "private":
        return f"/data/sessions/{session_id}/workspace"
    path = workspace.get("path")
    if not isinstance(path, str):
        raise ValueError("shared workspace path is missing")
    relative = PurePosixPath(path)
    if (
        relative.is_absolute()
        or not relative.parts
        or any(part in {".", ".."} for part in relative.parts)
    ):
        raise ValueError("shared workspace path is invalid")
    return str(PurePosixPath("/data") / relative)


def _timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _json_object(value: object) -> dict[str, object] | None:
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, str):
        parsed = json.loads(value)
        return dict(parsed) if isinstance(parsed, dict) else None
    return None
