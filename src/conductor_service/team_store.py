"""PostgreSQL operations for Team membership, IAM, endpoints, and request keys."""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime

import asyncpg

from conductor_service.db import Database
from conductor_service.team_security import EndpointCipher


@dataclass(frozen=True)
class RequestKeyResult:
    status: str
    id: str
    session_id: str | None
    task_id: str | None
    answer_id: str | None


@dataclass(frozen=True)
class RequestResourceIds:
    session_id: str | None = None
    task_id: str | None = None
    answer_id: str | None = None

    def __post_init__(self) -> None:
        if self.session_id is None and self.task_id is None and self.answer_id is None:
            raise ValueError("an idempotent request must create or reference a business resource")


@dataclass(frozen=True)
class EndpointSnapshot:
    value: dict[str, object]
    encrypted_api_key: bytes


def canonical_request_hash(value: object) -> bytes:
    """Hash one JSON value using stable key order and compact UTF-8 encoding."""
    serialized = json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(serialized.encode("utf-8")).digest()


class _ConcurrentRequestKey(Exception):
    pass


class TeamStore:
    def __init__(self, database: Database, endpoint_cipher: EndpointCipher | None) -> None:
        self._db = database
        self._endpoint_cipher = endpoint_cipher

    @property
    def endpoint_encryption_available(self) -> bool:
        return self._endpoint_cipher is not None

    async def user_exists(self, user_id: str) -> bool:
        return bool(
            await self._db.pool.fetchval(
                "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)", user_id
            )
        )

    async def create_team(
        self, team_id: str, name: str, user_id: str, created_at: datetime
    ) -> asyncpg.Record:
        async with (
            self._db.pool.acquire() as connection,
            connection.transaction(isolation="read_committed"),
        ):
            row = await connection.fetchrow(
                "INSERT INTO teams(id, name, created_at) VALUES ($1, $2, $3)"
                " RETURNING id, name, created_at",
                uuid.UUID(team_id),
                name,
                created_at,
            )
            await connection.execute(
                "INSERT INTO team_memberships(team_id, user_id, role, created_at)"
                " VALUES ($1, $2, 'owner', $3)",
                uuid.UUID(team_id),
                user_id,
                created_at,
            )
            return row

    async def get_team(self, team_id: str) -> asyncpg.Record | None:
        return await self._db.pool.fetchrow(
            "SELECT id, name, created_at FROM teams WHERE id = $1",
            uuid.UUID(team_id),
        )

    async def list_teams_for_user(
        self, user_id: str, limit: int, offset: int
    ) -> tuple[list[asyncpg.Record], int]:
        rows = await self._db.pool.fetch(
            "SELECT t.id, t.name, t.created_at, m.role FROM team_memberships m"
            " JOIN teams t ON t.id = m.team_id WHERE m.user_id = $1"
            " ORDER BY m.created_at DESC, t.id DESC LIMIT $2 OFFSET $3",
            user_id,
            limit,
            offset,
        )
        total = await self._db.pool.fetchval(
            "SELECT COUNT(*) FROM team_memberships WHERE user_id = $1", user_id
        )
        return list(rows), int(total)

    async def membership_role(self, team_id: str, user_id: str) -> str | None:
        return await self._db.pool.fetchval(
            "SELECT role FROM team_memberships WHERE team_id = $1 AND user_id = $2",
            uuid.UUID(team_id),
            user_id,
        )

    async def rename_team(self, team_id: str, name: str) -> asyncpg.Record | None:
        return await self._db.pool.fetchrow(
            "UPDATE teams SET name = $2 WHERE id = $1 RETURNING id, name, created_at",
            uuid.UUID(team_id),
            name,
        )

    async def get_runtime_instance_for_proxy(self, instance_id: str) -> asyncpg.Record | None:
        """Return the Team identity and availability of one public proxy target."""
        try:
            instance_uuid = uuid.UUID(instance_id)
        except (TypeError, ValueError):
            return None
        return await self._db.pool.fetchrow(
            "SELECT team_id, id, boot_id, admission_state, state"
            " FROM team_runtime_instances WHERE id = $1",
            instance_uuid,
        )

    async def list_runtime_instances_for_proxy(
        self, team_id: str, limit: int, offset: int
    ) -> tuple[list[asyncpg.Record], int]:
        team_uuid = uuid.UUID(team_id)
        rows = await self._db.pool.fetch(
            "SELECT team_id, id, cluster_id, ordinal, boot_id, admission_state, state"
            " FROM team_runtime_instances WHERE team_id = $1"
            " ORDER BY ordinal, id LIMIT $2 OFFSET $3",
            team_uuid,
            limit,
            offset,
        )
        total = await self._db.pool.fetchval(
            "SELECT COUNT(*) FROM team_runtime_instances WHERE team_id = $1", team_uuid
        )
        return list(rows), int(total)

    async def create_iam_account(
        self,
        team_id: str,
        account_id: str,
        name: str,
        permissions: list[str],
        now: datetime,
    ) -> asyncpg.Record:
        return await self._db.pool.fetchrow(
            "INSERT INTO team_iam_accounts("
            " team_id, id, name, permissions, enabled, created_at, updated_at)"
            " VALUES ($1, $2, $3, $4, true, $5, $5)"
            " RETURNING team_id, id, name, permissions, enabled, created_at, updated_at",
            uuid.UUID(team_id),
            uuid.UUID(account_id),
            name,
            permissions,
            now,
        )

    async def get_iam_account(self, team_id: str, account_id: str) -> asyncpg.Record | None:
        return await self._db.pool.fetchrow(
            "SELECT team_id, id, name, permissions, enabled, created_at, updated_at"
            " FROM team_iam_accounts WHERE team_id = $1 AND id = $2",
            uuid.UUID(team_id),
            uuid.UUID(account_id),
        )

    async def list_iam_accounts(
        self, team_id: str, limit: int, offset: int
    ) -> tuple[list[asyncpg.Record], int]:
        team_uuid = uuid.UUID(team_id)
        rows = await self._db.pool.fetch(
            "SELECT team_id, id, name, permissions, enabled, created_at, updated_at"
            " FROM team_iam_accounts WHERE team_id = $1"
            " ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3",
            team_uuid,
            limit,
            offset,
        )
        total = await self._db.pool.fetchval(
            "SELECT COUNT(*) FROM team_iam_accounts WHERE team_id = $1",
            team_uuid,
        )
        return list(rows), int(total)

    async def update_iam_account(
        self,
        team_id: str,
        account_id: str,
        *,
        name: str | None,
        permissions: list[str] | None,
        enabled: bool | None,
        now: datetime,
    ) -> asyncpg.Record | None:
        return await self._db.pool.fetchrow(
            "UPDATE team_iam_accounts SET"
            " name = COALESCE($3, name), permissions = COALESCE($4, permissions),"
            " enabled = COALESCE($5, enabled), updated_at = $6"
            " WHERE team_id = $1 AND id = $2"
            " RETURNING team_id, id, name, permissions, enabled, created_at, updated_at",
            uuid.UUID(team_id),
            uuid.UUID(account_id),
            name,
            permissions,
            enabled,
            now,
        )

    async def create_iam_credential(
        self,
        team_id: str,
        credential_id: str,
        account_id: str,
        token_hash: bytes,
        created_at: datetime,
        expires_at: datetime,
    ) -> asyncpg.Record | None:
        return await self._db.pool.fetchrow(
            "INSERT INTO team_iam_credentials("
            " team_id, id, iam_account_id, token_hash, created_at, expires_at, revoked_at)"
            " SELECT $1, $2, id, $4, $5, $6, NULL FROM team_iam_accounts"
            " WHERE team_id = $1 AND id = $3"
            " RETURNING id, iam_account_id, created_at, expires_at, revoked_at",
            uuid.UUID(team_id),
            uuid.UUID(credential_id),
            uuid.UUID(account_id),
            token_hash,
            created_at,
            expires_at,
        )

    async def list_iam_credentials(
        self, team_id: str, account_id: str, limit: int, offset: int
    ) -> tuple[list[asyncpg.Record], int] | None:
        team_uuid = uuid.UUID(team_id)
        account_uuid = uuid.UUID(account_id)
        if await self.get_iam_account(team_id, account_id) is None:
            return None
        rows = await self._db.pool.fetch(
            "SELECT id, iam_account_id, created_at, expires_at, revoked_at"
            " FROM team_iam_credentials"
            " WHERE team_id = $1 AND iam_account_id = $2"
            " ORDER BY created_at DESC, id DESC LIMIT $3 OFFSET $4",
            team_uuid,
            account_uuid,
            limit,
            offset,
        )
        total = await self._db.pool.fetchval(
            "SELECT COUNT(*) FROM team_iam_credentials WHERE team_id = $1 AND iam_account_id = $2",
            team_uuid,
            account_uuid,
        )
        return list(rows), int(total)

    async def revoke_iam_credential(
        self,
        team_id: str,
        account_id: str,
        credential_id: str,
        revoked_at: datetime,
    ) -> bool:
        credential = await self._db.pool.fetchval(
            "UPDATE team_iam_credentials SET revoked_at = COALESCE(revoked_at, $4)"
            " WHERE team_id = $1 AND iam_account_id = $2 AND id = $3 RETURNING id",
            uuid.UUID(team_id),
            uuid.UUID(account_id),
            uuid.UUID(credential_id),
            revoked_at,
        )
        return credential is not None

    async def authenticate_iam(self, token_hash: bytes, now: datetime) -> asyncpg.Record | None:
        return await self._db.pool.fetchrow(
            "SELECT c.id AS credential_id, a.id AS iam_account_id, a.team_id,"
            " a.permissions, c.expires_at"
            " FROM team_iam_credentials c"
            " JOIN team_iam_accounts a"
            "   ON a.team_id = c.team_id AND a.id = c.iam_account_id"
            " WHERE c.token_hash = $1 AND c.expires_at > $2"
            "   AND c.revoked_at IS NULL AND a.enabled",
            token_hash,
            now,
        )

    async def create_endpoint(
        self,
        team_id: str,
        endpoint_id: str,
        *,
        name: str,
        provider: str,
        protocol: str,
        base_url: str,
        models: list[str],
        api_key: str,
        enabled: bool,
        now: datetime,
    ) -> asyncpg.Record:
        cipher = self._require_cipher()
        encrypted = cipher.encrypt(api_key, team_id, endpoint_id, 1)
        return await self._db.pool.fetchrow(
            "INSERT INTO team_llm_endpoints("
            " team_id, id, name, provider, auth_mode, protocol, base_url, models,"
            " encrypted_api_key, revision, enabled, created_at, updated_at)"
            " VALUES ($1, $2, $3, $4, 'token', $5, $6, $7, $8, 1, $9, $10, $10)"
            " RETURNING team_id, id, name, provider, auth_mode, protocol, base_url,"
            " models, revision, enabled, created_at, updated_at",
            uuid.UUID(team_id),
            uuid.UUID(endpoint_id),
            name,
            provider,
            protocol,
            base_url,
            models,
            encrypted,
            enabled,
            now,
        )

    async def get_endpoint(self, team_id: str, endpoint_id: str) -> asyncpg.Record | None:
        return await self._db.pool.fetchrow(
            "SELECT team_id, id, name, provider, auth_mode, protocol, base_url,"
            " models, revision, enabled, created_at, updated_at"
            " FROM team_llm_endpoints WHERE team_id = $1 AND id = $2",
            uuid.UUID(team_id),
            uuid.UUID(endpoint_id),
        )

    async def list_endpoints(
        self, team_id: str, limit: int, offset: int
    ) -> tuple[list[asyncpg.Record], int]:
        team_uuid = uuid.UUID(team_id)
        rows = await self._db.pool.fetch(
            "SELECT team_id, id, name, provider, auth_mode, protocol, base_url,"
            " models, revision, enabled, created_at, updated_at"
            " FROM team_llm_endpoints WHERE team_id = $1"
            " ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3",
            team_uuid,
            limit,
            offset,
        )
        total = await self._db.pool.fetchval(
            "SELECT COUNT(*) FROM team_llm_endpoints WHERE team_id = $1",
            team_uuid,
        )
        return list(rows), int(total)

    async def update_endpoint(
        self,
        team_id: str,
        endpoint_id: str,
        expected_revision: int,
        changes: dict[str, object],
        now: datetime,
    ) -> tuple[str, asyncpg.Record | None]:
        cipher = self._require_cipher()
        team_uuid = uuid.UUID(team_id)
        endpoint_uuid = uuid.UUID(endpoint_id)
        async with self._db.pool.acquire() as connection, connection.transaction():
            current = await connection.fetchrow(
                "SELECT name, provider, protocol, base_url, models, encrypted_api_key,"
                " revision, enabled FROM team_llm_endpoints"
                " WHERE team_id = $1 AND id = $2 FOR UPDATE",
                team_uuid,
                endpoint_uuid,
            )
            if current is None:
                return "not_found", None
            if current["revision"] != expected_revision:
                return "revision_mismatch", None
            api_key_value = changes.get("api_key")
            if api_key_value is None:
                api_key = cipher.decrypt(
                    bytes(current["encrypted_api_key"]),
                    team_id,
                    endpoint_id,
                    current["revision"],
                )
            else:
                api_key = str(api_key_value)
            revision = current["revision"] + 1
            encrypted = cipher.encrypt(api_key, team_id, endpoint_id, revision)
            row = await connection.fetchrow(
                "UPDATE team_llm_endpoints SET name = $3, base_url = $4, models = $5,"
                " encrypted_api_key = $6, revision = $7, enabled = $8, updated_at = $9"
                " WHERE team_id = $1 AND id = $2"
                " RETURNING team_id, id, name, provider, auth_mode, protocol, base_url,"
                " models, revision, enabled, created_at, updated_at",
                team_uuid,
                endpoint_uuid,
                changes.get("name", current["name"]),
                changes.get("base_url", current["base_url"]),
                changes.get("models", current["models"]),
                encrypted,
                revision,
                changes.get("enabled", current["enabled"]),
                now,
            )
            return "updated", row

    async def endpoint_snapshot(
        self, team_id: str, endpoint_id: str, model: str
    ) -> EndpointSnapshot | None:
        row = await self._db.pool.fetchrow(
            "SELECT id, revision, provider, auth_mode, protocol, base_url, models,"
            " encrypted_api_key FROM team_llm_endpoints"
            " WHERE team_id = $1 AND id = $2 AND enabled",
            uuid.UUID(team_id),
            uuid.UUID(endpoint_id),
        )
        if row is None or model not in row["models"]:
            return None
        snapshot = {
            "endpoint_id": str(row["id"]),
            "revision": row["revision"],
            "provider": row["provider"],
            "auth_mode": row["auth_mode"],
            "protocol": row["protocol"],
            "base_url": row["base_url"],
            "model": model,
        }
        return EndpointSnapshot(snapshot, bytes(row["encrypted_api_key"]))

    def decrypt_endpoint_snapshot(self, team_id: str, snapshot: EndpointSnapshot) -> str:
        cipher = self._require_cipher()
        return cipher.decrypt(
            snapshot.encrypted_api_key,
            team_id,
            str(snapshot.value["endpoint_id"]),
            int(snapshot.value["revision"]),
        )

    async def execute_idempotent_request(
        self,
        *,
        team_id: str,
        operation: str,
        parent_id: str,
        key: str,
        request_hash: bytes,
        create_resource: Callable[[asyncpg.Connection], Awaitable[RequestResourceIds]],
    ) -> RequestKeyResult:
        """Create a business resource and its request key in one database transaction.

        The callback must use the supplied connection. A concurrent request-key
        winner rolls back this callback's writes before returning the stored result.
        """
        team_uuid = uuid.UUID(team_id)
        async with self._db.pool.acquire() as connection, connection.transaction():
            await connection.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))",
                str(team_uuid),
            )
            row = await self._request_key_row(connection, team_uuid, operation, parent_id, key)
            if row is not None:
                return self._request_key_result(row, request_hash)

            try:
                async with connection.transaction():
                    resources = await create_resource(connection)
                    request_id = uuid.uuid4()
                    row = await connection.fetchrow(
                        "INSERT INTO team_request_keys("
                        " team_id, id, operation, parent_id, key, request_hash,"
                        " session_id, task_id, answer_id, created_at)"
                        " VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"
                        " ON CONFLICT(team_id, operation, parent_id, key) DO NOTHING"
                        " RETURNING id, request_hash, session_id, task_id, answer_id",
                        team_uuid,
                        request_id,
                        operation,
                        parent_id,
                        key,
                        request_hash,
                        uuid.UUID(resources.session_id) if resources.session_id else None,
                        uuid.UUID(resources.task_id) if resources.task_id else None,
                        uuid.UUID(resources.answer_id) if resources.answer_id else None,
                        datetime.now(UTC),
                    )
                    if row is None:
                        raise _ConcurrentRequestKey
            except _ConcurrentRequestKey:
                row = await self._request_key_row(connection, team_uuid, operation, parent_id, key)
                assert row is not None
                return self._request_key_result(row, request_hash)

            assert row is not None
            return self._request_key_result(row, request_hash, created=True)

    async def get_idempotent_request(
        self,
        *,
        team_id: str,
        operation: str,
        parent_id: str,
        key: str,
        request_hash: bytes,
    ) -> RequestKeyResult | None:
        """Return a stored request-key result without creating a resource."""
        async with self._db.pool.acquire() as connection:
            row = await self._request_key_row(
                connection,
                uuid.UUID(team_id),
                operation,
                parent_id,
                key,
            )
        return None if row is None else self._request_key_result(row, request_hash)

    @staticmethod
    async def _request_key_row(
        connection: asyncpg.Connection,
        team_id: uuid.UUID,
        operation: str,
        parent_id: str,
        key: str,
    ) -> asyncpg.Record | None:
        return await connection.fetchrow(
            "SELECT id, request_hash, session_id, task_id, answer_id"
            " FROM team_request_keys"
            " WHERE team_id = $1 AND operation = $2 AND parent_id = $3 AND key = $4",
            team_id,
            operation,
            parent_id,
            key,
        )

    @staticmethod
    def _request_key_result(
        row: asyncpg.Record, request_hash: bytes, *, created: bool = False
    ) -> RequestKeyResult:
        if created:
            status = "created"
        else:
            status = (
                "replayed"
                if hmac.compare_digest(bytes(row["request_hash"]), request_hash)
                else "conflict"
            )
        return RequestKeyResult(
            status=status,
            id=str(row["id"]),
            session_id=str(row["session_id"]) if row["session_id"] else None,
            task_id=str(row["task_id"]) if row["task_id"] else None,
            answer_id=str(row["answer_id"]) if row["answer_id"] else None,
        )

    def _require_cipher(self) -> EndpointCipher:
        if self._endpoint_cipher is None:
            raise RuntimeError("endpoint encryption is not configured")
        return self._endpoint_cipher
