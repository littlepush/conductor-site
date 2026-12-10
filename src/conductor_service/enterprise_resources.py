"""Enterprise runtime resource declarations and safe replica changes."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

import asyncpg

from conductor_service.config import EnterpriseRuntimeConfig
from conductor_service.db import Database
from conductor_service.enterprise_artifacts import EnterpriseArtifacts, enterprise_namespace
from conductor_service.enterprise_scheduler import EnterpriseScheduler
from conductor_service.enterprise_store import canonical_request_hash

logger = logging.getLogger(__name__)

_ACTIVE_SCALE_STATES = frozenset({"scaling_up", "draining", "applying"})
_ACTIVE_UPGRADE_STATES = frozenset({"draining", "replacing"})
_UPGRADE_REPLACE_TIMEOUT = timedelta(seconds=600)
_PERMANENT_RESOURCE_ERRORS = frozenset(
    {
        "invalid_resource_spec",
        "resource_access_denied",
        "image_contract_invalid",
        "image_incompatible",
        "state_storage_incompatible",
    }
)


class RuntimeResourceError(Exception):
    """A stable API error raised before a resource operation is recorded."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class ResourceReconcileError(Exception):
    """An error reported by the Kubernetes resource adapter."""

    def __init__(self, code: str, message: str, *, permanent: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.permanent = permanent


@dataclass(frozen=True)
class RuntimeInstanceTarget:
    instance_id: str
    ordinal: int
    boot_id: str | None
    pod_uid: str | None = None
    confirmed_stopped_boot_id: str | None = None


@dataclass(frozen=True)
class RuntimeClusterDeclaration:
    enterprise_id: str
    cluster_id: str
    namespace: str
    image_reference: str
    private_image: bool
    claim_name: str
    storage_class: str
    storage_size_gib: int
    max_baton_processes: int
    cpu_request_millicores: int
    cpu_limit_millicores: int
    memory_request_mib: int
    memory_limit_mib: int
    create_claim: bool
    instances: tuple[RuntimeInstanceTarget, ...]


@dataclass(frozen=True)
class StorageObservation:
    """The adapter must verify fsync and same-directory atomic rename before setting verified."""

    verified: bool
    claim_uid: str | None = None


@dataclass(frozen=True)
class RuntimeInstanceObservation:
    ordinal: int
    boot_id: str | None
    pod_uid: str | None
    ready: bool
    failure_code: str | None = None
    live_baton_processes: int | None = None
    spawn_reservations: int | None = None
    waiting_jobs: int | None = None
    admitted_turns: int | None = None
    confirmed_stopped_boot_id: str | None = None


@dataclass(frozen=True)
class RuntimeResourceObservation:
    actual_replicas: int
    instances: tuple[RuntimeInstanceObservation, ...]


class RuntimeResourceDriver(Protocol):
    """Create or inspect protected Kubernetes resources using deterministic names."""

    async def ensure_storage(self, declaration: RuntimeClusterDeclaration) -> StorageObservation:
        """Create or verify the Retain RWX claim and test its required file operations."""

    async def ensure_runtime(
        self, declaration: RuntimeClusterDeclaration, replicas: int
    ) -> RuntimeResourceObservation:
        """Create or update the namespace resources and return current Pod observations."""

    async def set_admission(
        self,
        declaration: RuntimeClusterDeclaration,
        instances: tuple[RuntimeInstanceTarget, ...],
        state: str,
        scale_operation_id: str,
    ) -> None:
        """Notify selected instances that their persisted admission state changed."""

    async def delete_instance(
        self, declaration: RuntimeClusterDeclaration, target: RuntimeInstanceTarget
    ) -> None:
        """Delete one Pod so the StatefulSet recreates it from the current template."""

    async def close(self) -> None:
        """Release network resources owned by the driver."""


class EnterpriseResources:
    """Persist cluster intent and reconcile it through a Kubernetes adapter."""

    def __init__(
        self,
        database: Database,
        scheduler: EnterpriseScheduler,
        config: EnterpriseRuntimeConfig,
        driver: RuntimeResourceDriver,
    ) -> None:
        self._db = database
        self._scheduler = scheduler
        self._config = config
        self._driver = driver

    @property
    def driver(self) -> RuntimeResourceDriver:
        return self._driver

    async def close(self) -> None:
        await self._driver.close()

    async def run(self, *, poll_interval: float = 1.0) -> None:
        while True:
            try:
                await self.run_once(datetime.now(UTC))
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("enterprise resource reconciliation failed")
            await asyncio.sleep(poll_interval)

    async def create_cluster(
        self,
        *,
        enterprise_id: str,
        image_id: str | None,
        replicas: int,
        max_baton_processes: int,
        shared_volume_id: str | None,
        now: datetime,
    ) -> asyncpg.Record:
        enterprise_uuid = uuid.UUID(enterprise_id)
        cluster_id = uuid.uuid4()
        async with self._db.pool.acquire() as connection, connection.transaction():
            if image_id is None:
                default_id = await EnterpriseArtifacts.read_default_image_id(connection)
                if default_id is None:
                    raise RuntimeResourceError(
                        "default_image_unavailable",
                        "the default runtime image is not configured",
                    )
                selected_image_id = uuid.UUID(default_id)
            else:
                selected_image_id = uuid.UUID(image_id)
        volume_uuid = uuid.UUID(shared_volume_id) if shared_volume_id else None
        async with self._db.pool.acquire() as connection, connection.transaction():
            await EnterpriseScheduler._lock_enterprise(connection, enterprise_uuid)
            existing = await connection.fetchval(
                "SELECT id FROM enterprise_runtime_clusters WHERE enterprise_id = $1",
                enterprise_uuid,
            )
            if existing is not None:
                raise RuntimeResourceError(
                    "runtime_cluster_exists", "the enterprise already has a runtime cluster"
                )
            image = await connection.fetchrow(
                "SELECT id, enterprise_id, reference, enabled FROM enterprise_images WHERE id = $1",
                selected_image_id,
            )
            if (
                image is None
                or not image["enabled"]
                or image["enterprise_id"] not in (None, enterprise_uuid)
            ):
                raise RuntimeResourceError("image_not_found", "runtime image not found")
            if volume_uuid is None:
                claim_name = f"conductor-state-{cluster_id.hex}"
            else:
                volume = await connection.fetchrow(
                    "SELECT claim_name, access_mode, enabled FROM enterprise_volumes"
                    " WHERE enterprise_id = $1 AND id = $2",
                    enterprise_uuid,
                    volume_uuid,
                )
                if volume is None:
                    raise RuntimeResourceError("volume_not_found", "shared volume not found")
                if not volume["enabled"] or volume["access_mode"] != "ReadWriteMany":
                    raise RuntimeResourceError(
                        "volume_access_incompatible", "shared volume must be an enabled RWX claim"
                    )
                claim_name = volume["claim_name"]
            state_storage = {
                "mode": "enterprise_shared",
                "persistent": True,
                "claim_name": claim_name,
                "claim_uid": None,
                "storage_class": self._config.storage_class,
                "size_gib": self._config.storage_size_gib,
                "access_mode": "ReadWriteMany",
                "retention": "Retain",
            }
            row = await connection.fetchrow(
                "INSERT INTO enterprise_runtime_clusters("
                " enterprise_id, id, image_id, replicas, desired_replicas,"
                " max_baton_processes, shared_volume_id, state_storage, state, failure_code,"
                " created_at, updated_at)"
                " VALUES ($1, $2, $3, $4, $4, $5, $6, $7, 'provisioning', NULL, $8, $8)"
                " RETURNING *",
                enterprise_uuid,
                cluster_id,
                selected_image_id,
                replicas,
                max_baton_processes,
                volume_uuid,
                json.dumps(state_storage),
                now,
            )
            await self._ensure_instance_rows(connection, enterprise_uuid, cluster_id, replicas, now)
            return row

    async def get_cluster(self, enterprise_id: str) -> asyncpg.Record | None:
        return await self._db.pool.fetchrow(
            "SELECT * FROM enterprise_runtime_clusters WHERE enterprise_id = $1",
            uuid.UUID(enterprise_id),
        )

    async def default_image_id(self) -> str | None:
        async with self._db.pool.acquire() as connection:
            return await EnterpriseArtifacts.read_default_image_id(connection)

    async def list_instances(
        self, enterprise_id: str, limit: int, offset: int
    ) -> tuple[list[asyncpg.Record], int]:
        enterprise_uuid = uuid.UUID(enterprise_id)
        rows = await self._db.pool.fetch(
            "SELECT i.*, c.max_baton_processes,"
            " (SELECT COUNT(*) FROM enterprise_agent_tasks t"
            "   WHERE t.enterprise_id = i.enterprise_id AND t.instance_id = i.id"
            "     AND t.admitted) AS reserved_turns,"
            " (SELECT COUNT(*) FROM enterprise_agent_sessions s"
            "   WHERE s.enterprise_id = i.enterprise_id AND s.home_instance_id = i.id)"
            "   AS bound_sessions"
            " FROM enterprise_runtime_instances i"
            " JOIN enterprise_runtime_clusters c"
            "   ON c.enterprise_id = i.enterprise_id AND c.id = i.cluster_id"
            " WHERE i.enterprise_id = $1 ORDER BY i.ordinal LIMIT $2 OFFSET $3",
            enterprise_uuid,
            limit,
            offset,
        )
        total = await self._db.pool.fetchval(
            "SELECT COUNT(*) FROM enterprise_runtime_instances WHERE enterprise_id = $1",
            enterprise_uuid,
        )
        return list(rows), int(total)

    async def request_scale(
        self,
        *,
        enterprise_id: str,
        replicas: int,
        request_key: str,
        now: datetime,
    ) -> tuple[asyncpg.Record, bool]:
        enterprise_uuid = uuid.UUID(enterprise_id)
        request_hash = canonical_request_hash({"replicas": replicas})
        async with self._db.pool.acquire() as connection, connection.transaction():
            await EnterpriseScheduler._lock_enterprise(connection, enterprise_uuid)
            previous = await connection.fetchrow(
                "SELECT * FROM enterprise_scale_operations"
                " WHERE enterprise_id = $1 AND request_key = $2 FOR UPDATE",
                enterprise_uuid,
                request_key,
            )
            if previous is not None:
                if bytes(previous["request_hash"]) != request_hash:
                    raise RuntimeResourceError(
                        "idempotency_conflict",
                        "the idempotency key was already used with another request",
                    )
                return previous, previous["state"] == "completed"
            cluster = await connection.fetchrow(
                "SELECT * FROM enterprise_runtime_clusters WHERE enterprise_id = $1 FOR UPDATE",
                enterprise_uuid,
            )
            if cluster is None:
                raise RuntimeResourceError("runtime_cluster_not_found", "runtime cluster not found")
            active = await connection.fetchval(
                "SELECT id FROM enterprise_scale_operations"
                " WHERE cluster_id = $1 AND state = ANY($2::TEXT[]) FOR UPDATE",
                cluster["id"],
                list(_ACTIVE_SCALE_STATES),
            )
            if active is not None:
                raise RuntimeResourceError(
                    "scale_in_progress", "another replica change is still in progress"
                )
            operation_id = uuid.uuid4()
            if (
                replicas == cluster["replicas"]
                and replicas == cluster["desired_replicas"]
                and cluster["state"] == "ready"
            ):
                state = "completed"
                retiring_ids: list[uuid.UUID] = []
            elif replicas >= cluster["replicas"]:
                state = "scaling_up"
                retiring_ids = []
                await self._ensure_instance_rows(
                    connection, enterprise_uuid, cluster["id"], replicas, now
                )
            else:
                state = "draining"
                retiring = await connection.fetch(
                    "SELECT id FROM enterprise_runtime_instances"
                    " WHERE enterprise_id = $1 AND cluster_id = $2 AND ordinal >= $3"
                    "   AND admission_state <> 'stopped' ORDER BY ordinal",
                    enterprise_uuid,
                    cluster["id"],
                    replicas,
                )
                retiring_ids = [row["id"] for row in retiring]
                await connection.execute(
                    "UPDATE enterprise_runtime_instances"
                    " SET admission_state = 'draining', updated_at = $4"
                    " WHERE enterprise_id = $1 AND cluster_id = $2 AND ordinal >= $3"
                    "   AND admission_state <> 'stopped'",
                    enterprise_uuid,
                    cluster["id"],
                    replicas,
                    now,
                )
            row = await connection.fetchrow(
                "INSERT INTO enterprise_scale_operations("
                " enterprise_id, id, cluster_id, from_replicas, target_replicas, state,"
                " retiring_instance_ids, request_key, request_hash, created_at, updated_at)"
                " VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10) RETURNING *",
                enterprise_uuid,
                operation_id,
                cluster["id"],
                cluster["replicas"],
                replicas,
                state,
                retiring_ids,
                request_key,
                request_hash,
                now,
            )
            await connection.execute(
                "UPDATE enterprise_runtime_clusters SET desired_replicas = $2, updated_at = $3"
                " WHERE enterprise_id = $1",
                enterprise_uuid,
                replicas,
                now,
            )
            return row, state == "completed"

    async def get_scale_operation(
        self, enterprise_id: str, operation_id: str
    ) -> asyncpg.Record | None:
        return await self._db.pool.fetchrow(
            "SELECT o.*,"
            " (SELECT COUNT(*) FROM enterprise_agent_sessions s"
            "   WHERE s.enterprise_id = o.enterprise_id"
            "     AND s.owner_instance_id = ANY(o.retiring_instance_ids)) AS blocked_sessions,"
            " (SELECT COUNT(*) FROM enterprise_agent_tasks t"
            "   WHERE t.enterprise_id = o.enterprise_id AND t.admitted"
            "     AND t.instance_id = ANY(o.retiring_instance_ids)) AS active_tasks"
            " FROM enterprise_scale_operations o"
            " WHERE o.enterprise_id = $1 AND o.id = $2",
            uuid.UUID(enterprise_id),
            uuid.UUID(operation_id),
        )

    async def request_upgrade(
        self,
        *,
        enterprise_id: str,
        image_id: str,
        request_key: str,
        now: datetime,
    ) -> tuple[asyncpg.Record, bool]:
        """Record one rolling image upgrade; returns the operation and its completion."""
        enterprise_uuid = uuid.UUID(enterprise_id)
        target_uuid = uuid.UUID(image_id)
        request_hash = canonical_request_hash({"image_id": image_id})
        async with self._db.pool.acquire() as connection, connection.transaction():
            await EnterpriseScheduler._lock_enterprise(connection, enterprise_uuid)
            previous = await connection.fetchrow(
                "SELECT * FROM enterprise_upgrade_operations"
                " WHERE enterprise_id = $1 AND request_key = $2 FOR UPDATE",
                enterprise_uuid,
                request_key,
            )
            if previous is not None:
                if bytes(previous["request_hash"]) != request_hash:
                    raise RuntimeResourceError(
                        "idempotency_conflict",
                        "the idempotency key was already used with another request",
                    )
                return previous, previous["state"] == "completed"
            cluster = await connection.fetchrow(
                "SELECT * FROM enterprise_runtime_clusters WHERE enterprise_id = $1 FOR UPDATE",
                enterprise_uuid,
            )
            if cluster is None:
                raise RuntimeResourceError("runtime_cluster_not_found", "runtime cluster not found")
            active_scale = await connection.fetchval(
                "SELECT id FROM enterprise_scale_operations"
                " WHERE cluster_id = $1 AND state = ANY($2::TEXT[]) FOR UPDATE",
                cluster["id"],
                list(_ACTIVE_SCALE_STATES),
            )
            if active_scale is not None:
                raise RuntimeResourceError(
                    "scale_in_progress", "a replica change is still in progress"
                )
            active_upgrade = await connection.fetchval(
                "SELECT id FROM enterprise_upgrade_operations"
                " WHERE cluster_id = $1 AND state = ANY($2::TEXT[]) FOR UPDATE",
                cluster["id"],
                list(_ACTIVE_UPGRADE_STATES),
            )
            if active_upgrade is not None:
                raise RuntimeResourceError(
                    "upgrade_in_progress", "another image upgrade is still in progress"
                )
            target = await connection.fetchrow(
                "SELECT id, enterprise_id, architecture, enabled"
                " FROM enterprise_images WHERE id = $1",
                target_uuid,
            )
            if (
                target is None
                or not target["enabled"]
                or target["enterprise_id"] not in (None, enterprise_uuid)
            ):
                raise RuntimeResourceError("image_not_found", "runtime image not found")
            current = await connection.fetchrow(
                "SELECT architecture FROM enterprise_images WHERE id = $1",
                cluster["image_id"],
            )
            if current is None or current["architecture"] != target["architecture"]:
                raise RuntimeResourceError(
                    "image_architecture_mismatch",
                    "the target image architecture does not match the cluster",
                )
            operation_id = uuid.uuid4()
            completed = target_uuid == cluster["image_id"]
            row = await connection.fetchrow(
                "INSERT INTO enterprise_upgrade_operations("
                " enterprise_id, id, cluster_id, from_image_id, target_image_id, state,"
                " current_ordinal, request_key, request_hash, created_at, updated_at)"
                " VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10) RETURNING *",
                enterprise_uuid,
                operation_id,
                cluster["id"],
                cluster["image_id"],
                target_uuid,
                "completed" if completed else "draining",
                cluster["replicas"] if completed else 0,
                request_key,
                request_hash,
                now,
            )
            if not completed:
                await connection.execute(
                    "UPDATE enterprise_runtime_clusters SET image_id = $2, updated_at = $3"
                    " WHERE enterprise_id = $1",
                    enterprise_uuid,
                    target_uuid,
                    now,
                )
            return row, completed

    async def get_upgrade_operation(
        self, enterprise_id: str, operation_id: str
    ) -> asyncpg.Record | None:
        return await self._db.pool.fetchrow(
            "SELECT * FROM enterprise_upgrade_operations"
            " WHERE enterprise_id = $1 AND id = $2",
            uuid.UUID(enterprise_id),
            uuid.UUID(operation_id),
        )

    async def get_latest_upgrade_operation(self, enterprise_id: str) -> asyncpg.Record | None:
        return await self._db.pool.fetchrow(
            "SELECT * FROM enterprise_upgrade_operations"
            " WHERE enterprise_id = $1 ORDER BY created_at DESC, id DESC LIMIT 1",
            uuid.UUID(enterprise_id),
        )

    async def run_once(self, now: datetime) -> None:
        cluster_ids = await self._db.pool.fetch("SELECT id FROM enterprise_runtime_clusters")
        for row in cluster_ids:
            try:
                await self._reconcile_cluster(row["id"], now)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("runtime cluster reconciliation failed for %s", row["id"])

    async def _reconcile_cluster(self, cluster_id: uuid.UUID, now: datetime) -> None:
        row = await self._db.pool.fetchrow(
            "SELECT c.*, i.reference AS image_reference,"
            " i.enterprise_id IS NOT NULL AS private_image"
            " FROM enterprise_runtime_clusters c JOIN enterprise_images i ON i.id = c.image_id"
            " WHERE c.id = $1",
            cluster_id,
        )
        if row is None:
            return
        instance_rows = await self._db.pool.fetch(
            "SELECT id, ordinal, boot_id, pod_uid, confirmed_stopped_boot_id"
            " FROM enterprise_runtime_instances"
            " WHERE enterprise_id = $1 AND cluster_id = $2 ORDER BY ordinal",
            row["enterprise_id"],
            row["id"],
        )
        declaration = self._declaration(row, instance_rows)
        try:
            storage = await self._driver.ensure_storage(declaration)
        except ResourceReconcileError as exc:
            await self._record_resource_error(row, exc, now)
            return
        if not storage.verified or storage.claim_uid is None:
            await self._set_cluster_health(row, "provisioning", None, now)
            return
        raw_state_storage = row["state_storage"]
        state_storage = (
            json.loads(raw_state_storage)
            if isinstance(raw_state_storage, str)
            else dict(raw_state_storage)
        )
        known_uid = state_storage.get("claim_uid")
        if known_uid is not None and known_uid != storage.claim_uid:
            await self._record_resource_error(
                row,
                ResourceReconcileError(
                    "state_storage_incompatible",
                    "the state claim identity changed",
                    permanent=True,
                ),
                now,
            )
            return
        if known_uid is None:
            state_storage["claim_uid"] = storage.claim_uid
            await self._db.pool.execute(
                "UPDATE enterprise_runtime_clusters SET state_storage = $2, updated_at = $3"
                " WHERE id = $1",
                cluster_id,
                json.dumps(state_storage),
                now,
            )
        operation = await self._db.pool.fetchrow(
            "SELECT * FROM enterprise_scale_operations"
            " WHERE cluster_id = $1 AND state = ANY($2::TEXT[]) ORDER BY created_at LIMIT 1",
            cluster_id,
            list(_ACTIVE_SCALE_STATES),
        )
        upgrade = await self._db.pool.fetchrow(
            "SELECT * FROM enterprise_upgrade_operations"
            " WHERE cluster_id = $1 AND state = ANY($2::TEXT[]) ORDER BY created_at LIMIT 1",
            cluster_id,
            list(_ACTIVE_UPGRADE_STATES),
        )
        if upgrade is not None and upgrade["state"] == "draining":
            advanced = await self._drive_upgrade_drain(row, upgrade, now)
            if not advanced:
                return
        if operation is not None and operation["state"] == "draining":
            try:
                observation = await self._driver.ensure_runtime(declaration, row["replicas"])
            except ResourceReconcileError as exc:
                await self._record_resource_error(row, exc, now)
                return
            await self._record_observation(row, operation, observation, now)
            instance_rows = await self._db.pool.fetch(
                "SELECT id, ordinal, boot_id, pod_uid, confirmed_stopped_boot_id"
                " FROM enterprise_runtime_instances"
                " WHERE enterprise_id = $1 AND cluster_id = $2 ORDER BY ordinal",
                row["enterprise_id"],
                row["id"],
            )
            declaration = self._declaration(row, instance_rows)
            operation = await self._db.pool.fetchrow(
                "SELECT * FROM enterprise_scale_operations WHERE id = $1", operation["id"]
            )
        if operation is not None and operation["state"] == "draining":
            retiring_ids = set(operation["retiring_instance_ids"])
            retiring_instances = tuple(
                target
                for target, instance_row in zip(declaration.instances, instance_rows, strict=True)
                if instance_row["id"] in retiring_ids
            )
            try:
                await self._driver.set_admission(
                    declaration,
                    retiring_instances,
                    "draining",
                    str(operation["id"]),
                )
            except ResourceReconcileError as exc:
                await self._record_resource_error(row, exc, now)
                return
            ready = await self._drain(operation, now)
            if not ready:
                return
            operation = await self._db.pool.fetchrow(
                "SELECT * FROM enterprise_scale_operations WHERE id = $1", operation["id"]
            )
        desired = row["desired_replicas"]
        runtime_target = desired
        if operation is not None and operation["state"] == "draining":
            runtime_target = row["replicas"]
        try:
            observation = await self._driver.ensure_runtime(declaration, runtime_target)
        except ResourceReconcileError as exc:
            await self._record_resource_error(row, exc, now)
            return
        await self._record_observation(row, operation, observation, now)
        if upgrade is not None:
            await self._advance_upgrade(row, upgrade, now)

    async def _drain(self, operation: asyncpg.Record, now: datetime) -> bool:
        enterprise_id = operation["enterprise_id"]
        retiring_ids = list(operation["retiring_instance_ids"])
        async with self._db.pool.acquire() as connection, connection.transaction():
            await EnterpriseScheduler._lock_enterprise(connection, enterprise_id)
            current = await connection.fetchrow(
                "SELECT state FROM enterprise_scale_operations WHERE id = $1 FOR UPDATE",
                operation["id"],
            )
            if current is None or current["state"] != "draining":
                return False
            drained = await self._release_retiring_sessions(
                connection, enterprise_id, retiring_ids, now
            )
            if not drained:
                return False
            await connection.execute(
                "UPDATE enterprise_scale_operations SET state = 'applying', updated_at = $2"
                " WHERE id = $1",
                operation["id"],
                now,
            )
            return True

    async def _drain_upgrade(
        self, operation: asyncpg.Record, instance_id: uuid.UUID, now: datetime
    ) -> bool:
        """Drain the one instance an upgrade currently replaces; move to 'replacing'."""
        enterprise_id = operation["enterprise_id"]
        async with self._db.pool.acquire() as connection, connection.transaction():
            await EnterpriseScheduler._lock_enterprise(connection, enterprise_id)
            current = await connection.fetchrow(
                "SELECT state FROM enterprise_upgrade_operations WHERE id = $1 FOR UPDATE",
                operation["id"],
            )
            if current is None or current["state"] != "draining":
                return False
            drained = await self._release_retiring_sessions(
                connection, enterprise_id, [instance_id], now
            )
            if not drained:
                return False
            await connection.execute(
                "UPDATE enterprise_upgrade_operations SET state = 'replacing', updated_at = $2"
                " WHERE id = $1",
                operation["id"],
                now,
            )
            return True

    @staticmethod
    async def _release_retiring_sessions(
        connection: asyncpg.Connection,
        enterprise_id: uuid.UUID,
        retiring_ids: list[uuid.UUID],
        now: datetime,
    ) -> bool:
        """Release idle session owners and report whether anything still blocks."""
        sessions = await connection.fetch(
            "SELECT s.id, s.owner_instance_id, s.home_instance_id, s.active_task_id,"
            " s.checkpoint_generation, s.checkpoint_manifest_sha256,"
            " EXISTS(SELECT 1 FROM enterprise_agent_tasks history"
            "   WHERE history.enterprise_id = s.enterprise_id AND history.session_id = s.id"
            "     AND history.ever_spawned) AS has_execution_history,"
            " EXISTS(SELECT 1 FROM enterprise_agent_tasks active"
            "   WHERE active.enterprise_id = s.enterprise_id AND active.session_id = s.id"
            "     AND active.admitted) AS has_admitted_task"
            " FROM enterprise_agent_sessions s WHERE s.enterprise_id = $1"
            "   AND (s.owner_instance_id = ANY($2::UUID[])"
            "     OR s.home_instance_id = ANY($2::UUID[])) FOR UPDATE",
            enterprise_id,
            retiring_ids,
        )
        for session in sessions:
            if session["owner_instance_id"] in retiring_ids:
                checkpoint_ok = bool(
                    not session["has_execution_history"]
                    or (
                        session["checkpoint_generation"] is not None
                        and EnterpriseScheduler._valid_checkpoint_manifest(
                            session["checkpoint_manifest_sha256"]
                        )
                    )
                )
                if (
                    session["active_task_id"] is not None
                    or session["has_admitted_task"]
                    or not checkpoint_ok
                ):
                    continue
                await connection.execute(
                    "UPDATE enterprise_agent_sessions"
                    " SET owner_instance_id = NULL, owner_boot_id = NULL,"
                    " owner_epoch = owner_epoch + 1,"
                    " home_instance_id = CASE"
                    "   WHEN home_instance_id = ANY($3::UUID[]) THEN NULL ELSE home_instance_id END,"
                    " updated_at = $4 WHERE enterprise_id = $1 AND id = $2",
                    enterprise_id,
                    session["id"],
                    retiring_ids,
                    now,
                )
            elif session["home_instance_id"] in retiring_ids:
                await connection.execute(
                    "UPDATE enterprise_agent_sessions SET home_instance_id = NULL, updated_at = $3"
                    " WHERE enterprise_id = $1 AND id = $2",
                    enterprise_id,
                    session["id"],
                    now,
                )
        blocked = await connection.fetchval(
            "SELECT COUNT(*) FROM enterprise_agent_sessions"
            " WHERE enterprise_id = $1 AND owner_instance_id = ANY($2::UUID[])",
            enterprise_id,
            retiring_ids,
        )
        admitted = await connection.fetchval(
            "SELECT COUNT(*) FROM enterprise_agent_tasks"
            " WHERE enterprise_id = $1 AND admitted AND instance_id = ANY($2::UUID[])",
            enterprise_id,
            retiring_ids,
        )
        return not (blocked or admitted)

    async def _drive_upgrade_drain(
        self, cluster: asyncpg.Record, upgrade: asyncpg.Record, now: datetime
    ) -> bool:
        """Drain the current ordinal and delete its Pod; returns False to retry later."""
        enterprise_id = cluster["enterprise_id"]
        ordinal = upgrade["current_ordinal"]
        async with self._db.pool.acquire() as connection, connection.transaction():
            instance = await connection.fetchrow(
                "SELECT * FROM enterprise_runtime_instances"
                " WHERE enterprise_id = $1 AND cluster_id = $2 AND ordinal = $3 FOR UPDATE",
                enterprise_id,
                cluster["id"],
                ordinal,
            )
            if instance is None:
                await connection.execute(
                    "UPDATE enterprise_upgrade_operations"
                    " SET state = 'failed', error_code = 'instance_missing',"
                    " error_message = 'the instance row for the current ordinal is missing',"
                    " updated_at = $2 WHERE id = $1",
                    upgrade["id"],
                    now,
                )
                return False
            if instance["admission_state"] != "draining":
                await connection.execute(
                    "UPDATE enterprise_runtime_instances"
                    " SET admission_state = 'draining', updated_at = $4"
                    " WHERE enterprise_id = $1 AND cluster_id = $2 AND ordinal = $3",
                    enterprise_id,
                    cluster["id"],
                    ordinal,
                    now,
                )
        instance_rows = await self._db.pool.fetch(
            "SELECT id, ordinal, boot_id, pod_uid, confirmed_stopped_boot_id"
            " FROM enterprise_runtime_instances"
            " WHERE enterprise_id = $1 AND cluster_id = $2 ORDER BY ordinal",
            enterprise_id,
            cluster["id"],
        )
        declaration = self._declaration(cluster, instance_rows)
        target = next(item for item in declaration.instances if item.ordinal == ordinal)
        try:
            await self._driver.set_admission(
                declaration, (target,), "draining", str(upgrade["id"])
            )
        except ResourceReconcileError as exc:
            await self._record_resource_error(cluster, exc, now)
            return False
        drained = await self._drain_upgrade(upgrade, uuid.UUID(str(instance["id"])), now)
        if not drained:
            return False
        try:
            await self._driver.delete_instance(declaration, target)
        except ResourceReconcileError as exc:
            await self._record_resource_error(cluster, exc, now)
            return False
        return True

    async def _advance_upgrade(
        self, cluster: asyncpg.Record, upgrade: asyncpg.Record, now: datetime
    ) -> None:
        """Advance a replacing upgrade once the new Pod is ready, or fail on timeout."""
        current = await self._db.pool.fetchrow(
            "SELECT * FROM enterprise_upgrade_operations WHERE id = $1",
            upgrade["id"],
        )
        if current is None or current["state"] != "replacing":
            return
        enterprise_id = cluster["enterprise_id"]
        ordinal = current["current_ordinal"]
        instance = await self._db.pool.fetchrow(
            "SELECT * FROM enterprise_runtime_instances"
            " WHERE enterprise_id = $1 AND cluster_id = $2 AND ordinal = $3",
            enterprise_id,
            cluster["id"],
            ordinal,
        )
        if instance is None:
            return
        replaced = (
            instance["state"] == "ready"
            and instance["boot_id"] is not None
            and instance["confirmed_stopped_boot_id"] is not None
            and instance["boot_id"] != instance["confirmed_stopped_boot_id"]
        )
        if not replaced:
            if now - current["updated_at"] > _UPGRADE_REPLACE_TIMEOUT:
                await self._fail_upgrade(
                    current,
                    "upgrade_replacement_timeout",
                    "the replacement Pod did not become ready in time",
                    now,
                )
            return
        finished = ordinal + 1 >= cluster["replicas"]
        async with self._db.pool.acquire() as connection, connection.transaction():
            await connection.execute(
                "UPDATE enterprise_runtime_instances"
                " SET admission_state = 'active', updated_at = $3"
                " WHERE enterprise_id = $1 AND id = $2",
                enterprise_id,
                instance["id"],
                now,
            )
            await connection.execute(
                "UPDATE enterprise_upgrade_operations"
                " SET state = $2, current_ordinal = $3, updated_at = $4 WHERE id = $1",
                current["id"],
                "completed" if finished else "draining",
                ordinal + 1,
                now,
            )
        instance_rows = await self._db.pool.fetch(
            "SELECT id, ordinal, boot_id, pod_uid, confirmed_stopped_boot_id"
            " FROM enterprise_runtime_instances"
            " WHERE enterprise_id = $1 AND cluster_id = $2 ORDER BY ordinal",
            enterprise_id,
            cluster["id"],
        )
        declaration = self._declaration(cluster, instance_rows)
        target = next(item for item in declaration.instances if item.ordinal == ordinal)
        try:
            await self._driver.set_admission(
                declaration, (target,), "active", str(current["id"])
            )
        except ResourceReconcileError as exc:
            await self._record_resource_error(cluster, exc, now)

    async def _fail_upgrade(
        self, operation: asyncpg.Record, code: str, message: str, now: datetime
    ) -> None:
        await self._db.pool.execute(
            "UPDATE enterprise_upgrade_operations"
            " SET state = 'failed', error_code = $2, error_message = $3, updated_at = $4"
            " WHERE id = $1 AND state = ANY($5::TEXT[])",
            operation["id"],
            code,
            message,
            now,
            list(_ACTIVE_UPGRADE_STATES),
        )

    async def _record_observation(
        self,
        cluster: asyncpg.Record,
        operation: asyncpg.Record | None,
        observation: RuntimeResourceObservation,
        now: datetime,
    ) -> None:
        enterprise_id = cluster["enterprise_id"]
        by_ordinal = {item.ordinal: item for item in observation.instances}
        async with self._db.pool.acquire() as connection, connection.transaction():
            await EnterpriseScheduler._lock_enterprise(connection, enterprise_id)
            instances = await connection.fetch(
                "SELECT * FROM enterprise_runtime_instances"
                " WHERE enterprise_id = $1 AND cluster_id = $2 FOR UPDATE",
                enterprise_id,
                cluster["id"],
            )
            for instance in instances:
                observed = by_ordinal.get(instance["ordinal"])
                if observed is None:
                    state = "starting" if instance["first_ready_at"] is None else "unavailable"
                    await connection.execute(
                        "UPDATE enterprise_runtime_instances SET state = $3, failure_code = $4,"
                        " observed_at = $5, updated_at = $5 WHERE enterprise_id = $1 AND id = $2",
                        enterprise_id,
                        instance["id"],
                        state,
                        None if state == "starting" else "resource_temporarily_unavailable",
                        now,
                    )
                    continue
                state = (
                    "ready"
                    if observed.ready
                    else ("starting" if instance["first_ready_at"] is None else "unavailable")
                )
                old_boot_id = instance["boot_id"]
                new_boot_id = uuid.UUID(observed.boot_id) if observed.boot_id else None
                observed_confirmed_boot_id = (
                    uuid.UUID(observed.confirmed_stopped_boot_id)
                    if observed.confirmed_stopped_boot_id
                    else None
                )
                confirmed_boot_id = (
                    observed_confirmed_boot_id or instance["confirmed_stopped_boot_id"]
                )
                if old_boot_id is not None and observed_confirmed_boot_id == old_boot_id:
                    await connection.execute(
                        "UPDATE enterprise_runtime_instances"
                        " SET confirmed_stopped_boot_id = $3, confirmed_stopped_at = $4"
                        " WHERE enterprise_id = $1 AND id = $2",
                        enterprise_id,
                        instance["id"],
                        old_boot_id,
                        now,
                    )
                if (
                    old_boot_id is not None
                    and new_boot_id != old_boot_id
                    and confirmed_boot_id != old_boot_id
                ):
                    await connection.execute(
                        "UPDATE enterprise_runtime_instances"
                        " SET state = 'unavailable', failure_code = 'admission_conflict',"
                        " observed_at = $3, updated_at = $3"
                        " WHERE enterprise_id = $1 AND id = $2",
                        enterprise_id,
                        instance["id"],
                        now,
                    )
                    continue
                await connection.execute(
                    "UPDATE enterprise_runtime_instances SET boot_id = $3, pod_uid = $4,"
                    " state = $5, failure_code = $6,"
                    " first_ready_at = CASE WHEN $5 = 'ready'"
                    "   THEN COALESCE(first_ready_at, $11) ELSE first_ready_at END,"
                    " observed_live_baton = $7, observed_spawn_reservations = $8,"
                    " observed_waiting_jobs = $9, observed_admitted_turns = $10,"
                    " observed_at = $11, updated_at = $11"
                    " WHERE enterprise_id = $1 AND id = $2",
                    enterprise_id,
                    instance["id"],
                    new_boot_id,
                    observed.pod_uid,
                    state,
                    observed.failure_code,
                    observed.live_baton_processes,
                    observed.spawn_reservations,
                    observed.waiting_jobs,
                    observed.admitted_turns,
                    now,
                )
            current_operation = None
            if operation is not None:
                current_operation = await connection.fetchrow(
                    "SELECT * FROM enterprise_scale_operations WHERE id = $1 FOR UPDATE",
                    operation["id"],
                )
            if (
                current_operation is not None
                and current_operation["state"] == "applying"
                and observation.actual_replicas <= current_operation["target_replicas"]
            ):
                await connection.execute(
                    "UPDATE enterprise_runtime_instances"
                    " SET admission_state = 'stopped', state = 'unavailable',"
                    " failure_code = NULL, updated_at = $3"
                    " WHERE enterprise_id = $1 AND id = ANY($2::UUID[])",
                    enterprise_id,
                    list(current_operation["retiring_instance_ids"]),
                    now,
                )
                await self._complete_scale(
                    connection,
                    cluster["id"],
                    current_operation["id"],
                    current_operation["target_replicas"],
                    now,
                )
            elif (
                current_operation is not None
                and current_operation["state"] == "scaling_up"
                and observation.actual_replicas >= current_operation["target_replicas"]
                and await self._all_target_instances_ready(
                    connection,
                    enterprise_id,
                    cluster["id"],
                    current_operation["target_replicas"],
                )
            ):
                await self._complete_scale(
                    connection,
                    cluster["id"],
                    current_operation["id"],
                    current_operation["target_replicas"],
                    now,
                )
            await self._update_cluster_health(connection, cluster["id"], now)
        await self._release_confirmed_session_owners(enterprise_id, cluster["id"], now)

    async def _release_confirmed_session_owners(
        self, enterprise_id: uuid.UUID, cluster_id: uuid.UUID, now: datetime
    ) -> None:
        sessions = await self._db.pool.fetch(
            "SELECT s.id, s.owner_instance_id, s.owner_boot_id"
            " FROM enterprise_agent_sessions s"
            " JOIN enterprise_runtime_instances i"
            "   ON i.enterprise_id = s.enterprise_id AND i.id = s.owner_instance_id"
            " WHERE s.enterprise_id = $1 AND i.cluster_id = $2"
            "   AND s.active_task_id IS NULL"
            "   AND s.owner_boot_id = i.confirmed_stopped_boot_id"
            "   AND i.confirmed_stopped_at IS NOT NULL",
            enterprise_id,
            cluster_id,
        )
        for session in sessions:
            await self._scheduler.confirm_session_owner_stopped(
                enterprise_id=str(enterprise_id),
                session_id=str(session["id"]),
                instance_id=str(session["owner_instance_id"]),
                boot_id=str(session["owner_boot_id"]),
                now=now,
            )

    @staticmethod
    async def _complete_scale(
        connection: asyncpg.Connection,
        cluster_id: uuid.UUID,
        operation_id: uuid.UUID,
        replicas: int,
        now: datetime,
    ) -> None:
        await connection.execute(
            "UPDATE enterprise_runtime_clusters SET replicas = $2, updated_at = $3 WHERE id = $1",
            cluster_id,
            replicas,
            now,
        )
        await connection.execute(
            "UPDATE enterprise_scale_operations"
            " SET state = 'completed', error_code = NULL, error_message = NULL, updated_at = $2"
            " WHERE id = $1",
            operation_id,
            now,
        )

    @staticmethod
    async def _all_target_instances_ready(
        connection: asyncpg.Connection,
        enterprise_id: uuid.UUID,
        cluster_id: uuid.UUID,
        replicas: int,
    ) -> bool:
        return bool(
            await connection.fetchval(
                "SELECT COUNT(*) = $3 FROM enterprise_runtime_instances"
                " WHERE enterprise_id = $1 AND cluster_id = $2 AND ordinal < $3"
                "   AND admission_state = 'active' AND state = 'ready'",
                enterprise_id,
                cluster_id,
                replicas,
            )
        )

    async def _record_resource_error(
        self, cluster: asyncpg.Record, error: ResourceReconcileError, now: datetime
    ) -> None:
        permanent = error.permanent or error.code in _PERMANENT_RESOURCE_ERRORS
        state = (
            "failed"
            if permanent
            else ("provisioning" if cluster["state"] == "provisioning" else "degraded")
        )
        await self._db.pool.execute(
            "UPDATE enterprise_runtime_clusters SET state = $2, failure_code = $3, updated_at = $4"
            " WHERE id = $1",
            cluster["id"],
            state,
            error.code if permanent else None,
            now,
        )
        if permanent:
            await self._db.pool.execute(
                "UPDATE enterprise_scale_operations"
                " SET state = 'failed', error_code = 'resource_reconcile_failed',"
                " error_message = $2, updated_at = $3"
                " WHERE cluster_id = $1 AND state = ANY($4::TEXT[])",
                cluster["id"],
                str(error),
                now,
                list(_ACTIVE_SCALE_STATES),
            )
            await self._db.pool.execute(
                "UPDATE enterprise_upgrade_operations"
                " SET state = 'failed', error_code = 'resource_reconcile_failed',"
                " error_message = $2, updated_at = $3"
                " WHERE cluster_id = $1 AND state = ANY($4::TEXT[])",
                cluster["id"],
                str(error),
                now,
                list(_ACTIVE_UPGRADE_STATES),
            )

    async def _set_cluster_health(
        self, cluster: asyncpg.Record, state: str, failure_code: str | None, now: datetime
    ) -> None:
        await self._db.pool.execute(
            "UPDATE enterprise_runtime_clusters SET state = $2, failure_code = $3, updated_at = $4"
            " WHERE id = $1",
            cluster["id"],
            state,
            failure_code,
            now,
        )

    @staticmethod
    async def _update_cluster_health(
        connection: asyncpg.Connection, cluster_id: uuid.UUID, now: datetime
    ) -> None:
        cluster = await connection.fetchrow(
            "SELECT desired_replicas FROM enterprise_runtime_clusters WHERE id = $1", cluster_id
        )
        states = await connection.fetch(
            "SELECT state, failure_code FROM enterprise_runtime_instances"
            " WHERE cluster_id = $1 AND ordinal < $2 AND admission_state <> 'stopped'",
            cluster_id,
            cluster["desired_replicas"],
        )
        if len(states) == cluster["desired_replicas"] and all(
            row["state"] == "ready" for row in states
        ):
            state = "ready"
        elif all(row["state"] in {"starting", "ready"} for row in states):
            state = "provisioning"
        else:
            state = "degraded"
        await connection.execute(
            "UPDATE enterprise_runtime_clusters SET state = $2, failure_code = NULL, updated_at = $3"
            " WHERE id = $1",
            cluster_id,
            state,
            now,
        )

    @staticmethod
    async def _ensure_instance_rows(
        connection: asyncpg.Connection,
        enterprise_id: uuid.UUID,
        cluster_id: uuid.UUID,
        replicas: int,
        now: datetime,
    ) -> None:
        for ordinal in range(replicas):
            await connection.execute(
                "INSERT INTO enterprise_runtime_instances("
                " enterprise_id, id, cluster_id, ordinal, admission_state, state,"
                " created_at, updated_at)"
                " VALUES ($1, $2, $3, $4, 'active', 'starting', $5, $5)"
                " ON CONFLICT(cluster_id, ordinal) DO UPDATE"
                " SET admission_state = CASE"
                "   WHEN enterprise_runtime_instances.admission_state = 'stopped'"
                "   THEN 'active' ELSE enterprise_runtime_instances.admission_state END,"
                " state = CASE"
                "   WHEN enterprise_runtime_instances.admission_state = 'stopped'"
                "   THEN 'starting' ELSE enterprise_runtime_instances.state END,"
                " updated_at = $5",
                enterprise_id,
                uuid.uuid4(),
                cluster_id,
                ordinal,
                now,
            )

    def _declaration(
        self, row: asyncpg.Record, instances: list[asyncpg.Record]
    ) -> RuntimeClusterDeclaration:
        raw_storage = row["state_storage"]
        storage = json.loads(raw_storage) if isinstance(raw_storage, str) else raw_storage
        cluster_id = str(row["id"])
        return RuntimeClusterDeclaration(
            enterprise_id=str(row["enterprise_id"]),
            cluster_id=cluster_id,
            namespace=enterprise_namespace(self._config, str(row["enterprise_id"])),
            image_reference=row["image_reference"],
            private_image=bool(row["private_image"]),
            claim_name=storage["claim_name"],
            storage_class=storage["storage_class"],
            storage_size_gib=int(storage["size_gib"]),
            max_baton_processes=int(row["max_baton_processes"]),
            cpu_request_millicores=self._config.cpu_request_millicores,
            cpu_limit_millicores=self._config.cpu_limit_millicores,
            memory_request_mib=self._config.memory_request_mib,
            memory_limit_mib=self._config.memory_limit_mib,
            create_claim=row["shared_volume_id"] is None,
            instances=tuple(
                RuntimeInstanceTarget(
                    instance_id=str(instance["id"]),
                    ordinal=int(instance["ordinal"]),
                    boot_id=str(instance["boot_id"]) if instance["boot_id"] else None,
                    pod_uid=instance["pod_uid"],
                    confirmed_stopped_boot_id=(
                        str(instance["confirmed_stopped_boot_id"])
                        if instance["confirmed_stopped_boot_id"]
                        else None
                    ),
                )
                for instance in instances
            ),
        )
