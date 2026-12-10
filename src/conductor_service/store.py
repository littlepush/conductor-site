"""PostgreSQL storage operations for accounts, credentials, devices, and services."""

from __future__ import annotations

import hmac
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

import asyncpg

from conductor_service.db import Database


@dataclass(frozen=True)
class ExternalAccountResult:
    """The local-account result for one verified external identity."""

    status: Literal["created", "existing", "account_exists"]
    user_id: str | None
    email: str


@dataclass(frozen=True)
class ExternalLoginRequest:
    """A consumed external authorization request."""

    provider: str
    issuer: str
    client_id: str
    verifier: str
    nonce: str | None
    next_path: str
    app_state: str | None
    app_code_challenge: str | None


@dataclass(frozen=True)
class AppLoginExchange:
    """The account returned after consuming an App login code."""

    user_id: str
    email: str


@dataclass(frozen=True)
class ReverseTokenRegistration:
    """The result of registering or updating one podium connection credential."""

    status: Literal["created", "replaced", "invalid_pat", "not_found"]
    device_id: str | None = None
    service_id: str | None = None


@dataclass(frozen=True)
class ClientTokenIssue:
    """The result of issuing one service-specific client credential."""

    status: Literal["created", "invalid_pat", "not_found"]
    expires_at: str | None = None


class Store:
    """All SQL access for the conductor service."""

    def __init__(self, db: Database) -> None:
        self._db = db

    @asynccontextmanager
    async def _transaction(self) -> AsyncIterator[asyncpg.Connection]:
        """Borrow one connection and run an atomic READ COMMITTED transaction."""
        async with (
            self._db.pool.acquire() as connection,
            connection.transaction(isolation="read_committed"),
        ):
            yield connection

    async def _ensure_team_membership(self, transaction: asyncpg.Connection, user_id: str) -> None:
        """Create one default Team when the locked user has no membership."""
        locked_user = await transaction.fetchval(
            "SELECT id FROM users WHERE id = $1 FOR UPDATE", user_id
        )
        if locked_user is None:
            raise ValueError("user does not exist")
        has_membership = await transaction.fetchval(
            "SELECT EXISTS(SELECT 1 FROM team_memberships WHERE user_id = $1)", user_id
        )
        if has_membership:
            return
        team_id = uuid.uuid4()
        created_at = datetime.now(UTC)
        await transaction.execute(
            "INSERT INTO teams(id, name, created_at) VALUES ($1, 'user_default_team', $2)",
            team_id,
            created_at,
        )
        await transaction.execute(
            "INSERT INTO team_memberships(team_id, user_id, role, created_at)"
            " VALUES ($1, $2, 'owner', $3)",
            team_id,
            user_id,
            created_at,
        )

    # ---- users ----

    async def create_user(
        self, user_id: str, email: str, password_salt: bytes, password_hash: bytes, created_at: str
    ) -> bool:
        """Insert an account; return False when the normalized email already exists."""
        async with self._transaction() as transaction:
            inserted_id = await transaction.fetchval(
                "INSERT INTO users(id, email, password_salt, password_hash, created_at)"
                " VALUES ($1, $2, $3, $4, $5)"
                " ON CONFLICT(email) DO NOTHING RETURNING id",
                user_id,
                email,
                password_salt,
                password_hash,
                created_at,
            )
            if inserted_id is None:
                return False
            await self._ensure_team_membership(transaction, user_id)
            return True

    async def get_user_by_email(self, email: str) -> asyncpg.Record | None:
        """Return the account row for a normalized email."""
        return await self._db.pool.fetchrow(
            "SELECT id, email, password_salt, password_hash, created_at FROM users WHERE email = $1",
            email,
        )

    async def get_user_by_external_identity(
        self, issuer: str, subject: str
    ) -> asyncpg.Record | None:
        """Return the local account linked to an exact external identity."""
        return await self._db.pool.fetchrow(
            "SELECT u.id, u.email, u.created_at FROM external_identities i"
            " JOIN users u ON u.id = i.user_id"
            " WHERE i.issuer = $1 AND i.subject = $2",
            issuer,
            subject,
        )

    async def find_or_create_external_user(
        self,
        *,
        issuer: str,
        subject: str,
        email: str,
        user_id: str,
        password_salt: bytes,
        password_hash: bytes,
        created_at: str,
    ) -> ExternalAccountResult:
        """Find an external identity or create its user and link atomically."""
        async with self._transaction() as transaction:
            await transaction.execute(
                "SELECT pg_advisory_xact_lock("
                "8421, hashtext(jsonb_build_array($1::text, $2::text)::text))",
                issuer,
                subject,
            )
            identity_user = await transaction.fetchrow(
                "SELECT u.id, u.email FROM external_identities i"
                " JOIN users u ON u.id = i.user_id"
                " WHERE i.issuer = $1 AND i.subject = $2",
                issuer,
                subject,
            )
            if identity_user is not None:
                await self._ensure_team_membership(transaction, identity_user["id"])
                return ExternalAccountResult(
                    status="existing",
                    user_id=identity_user["id"],
                    email=identity_user["email"],
                )
            inserted_id = await transaction.fetchval(
                "INSERT INTO users(id, email, password_salt, password_hash, created_at)"
                " VALUES ($1, $2, $3, $4, $5)"
                " ON CONFLICT(email) DO NOTHING RETURNING id",
                user_id,
                email,
                password_salt,
                password_hash,
                created_at,
            )
            if inserted_id is None:
                return ExternalAccountResult(status="account_exists", user_id=None, email=email)
            await transaction.execute(
                "INSERT INTO external_identities(issuer, subject, user_id, created_at)"
                " VALUES ($1, $2, $3, $4)",
                issuer,
                subject,
                user_id,
                created_at,
            )
            await self._ensure_team_membership(transaction, user_id)
            return ExternalAccountResult(status="created", user_id=user_id, email=email)

    # ---- external login requests ----

    async def create_external_login_request(
        self,
        *,
        state_hash: bytes,
        browser_hash: bytes,
        provider: str,
        issuer: str,
        client_id: str,
        verifier: str,
        nonce: str | None,
        next_path: str,
        now: str,
        expires_at: str,
        app_state: str | None = None,
        app_code_challenge: str | None = None,
    ) -> None:
        """Store one authorization request after deleting expired requests."""
        async with self._transaction() as transaction:
            await transaction.execute(
                "DELETE FROM external_login_requests WHERE expires_at <= $1", now
            )
            await transaction.execute(
                "INSERT INTO external_login_requests("
                "state_hash, browser_hash, provider, issuer, client_id, verifier, nonce,"
                " next_path, app_state, app_code_challenge, expires_at)"
                " VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
                state_hash,
                browser_hash,
                provider,
                issuer,
                client_id,
                verifier,
                nonce,
                next_path,
                app_state,
                app_code_challenge,
                expires_at,
            )

    async def consume_external_login_request(
        self,
        *,
        state_hash: bytes,
        browser_hash: bytes,
        provider: str,
        issuer: str,
        client_id: str,
        now: str,
    ) -> ExternalLoginRequest | None:
        """Delete and return one matching unexpired authorization request."""
        async with self._transaction() as transaction:
            row = await transaction.fetchrow(
                "SELECT browser_hash, provider, issuer, client_id, verifier, nonce,"
                " next_path, app_state, app_code_challenge, expires_at"
                " FROM external_login_requests"
                " WHERE state_hash = $1 FOR UPDATE",
                state_hash,
            )
            if row is None:
                return None
            configuration_matches = (
                row["provider"] == provider
                and row["issuer"] == issuer
                and row["client_id"] == client_id
            )
            if row["expires_at"] <= now or not configuration_matches:
                await transaction.execute(
                    "DELETE FROM external_login_requests WHERE state_hash = $1", state_hash
                )
                return None
            if not hmac.compare_digest(row["browser_hash"], browser_hash):
                return None
            await transaction.execute(
                "DELETE FROM external_login_requests WHERE state_hash = $1", state_hash
            )
            return ExternalLoginRequest(
                provider=row["provider"],
                issuer=row["issuer"],
                client_id=row["client_id"],
                verifier=row["verifier"],
                nonce=row["nonce"],
                next_path=row["next_path"],
                app_state=row["app_state"],
                app_code_challenge=row["app_code_challenge"],
            )

    # ---- App login codes ----

    async def create_app_login_code(
        self,
        *,
        code_hash: bytes,
        user_id: str,
        code_challenge: str,
        now: str,
        expires_at: str,
    ) -> None:
        """Store one App login code after deleting expired codes."""
        async with self._transaction() as transaction:
            await self._ensure_team_membership(transaction, user_id)
            await transaction.execute("DELETE FROM app_login_codes WHERE expires_at <= $1", now)
            await transaction.execute(
                "INSERT INTO app_login_codes(code_hash, user_id, code_challenge, expires_at)"
                " VALUES ($1, $2, $3, $4)",
                code_hash,
                user_id,
                code_challenge,
                expires_at,
            )

    async def exchange_app_login_code(
        self,
        *,
        code_hash: bytes,
        code_challenge: str,
        token_hash: bytes,
        now: str,
        token_expires_at: str,
    ) -> AppLoginExchange | None:
        """Consume one matching code and create its App token atomically."""
        async with self._transaction() as transaction:
            user = await transaction.fetchrow(
                "WITH consumed AS ("
                " DELETE FROM app_login_codes"
                " WHERE code_hash = $1 AND code_challenge = $2 AND expires_at > $3"
                " RETURNING user_id"
                ")"
                " SELECT users.id, users.email FROM consumed"
                " JOIN users ON users.id = consumed.user_id",
                code_hash,
                code_challenge,
                now,
            )
            if user is None:
                return None
            await self._ensure_team_membership(transaction, user["id"])
            await transaction.execute("DELETE FROM app_tokens WHERE expires_at <= $1", now)
            await transaction.execute(
                "INSERT INTO app_tokens(token_hash, user_id, created_at, expires_at)"
                " VALUES ($1, $2, $3, $4)",
                token_hash,
                user["id"],
                now,
                token_expires_at,
            )
            return AppLoginExchange(user_id=user["id"], email=user["email"])

    # ---- web sessions ----

    async def create_web_session(
        self, user_id: str, token_hash: bytes, created_at: str, expires_at: str
    ) -> None:
        """Mint a browser session and delete expired sessions atomically."""
        async with self._transaction() as transaction:
            await self._ensure_team_membership(transaction, user_id)
            await transaction.execute("DELETE FROM web_sessions WHERE expires_at <= $1", created_at)
            await transaction.execute(
                "INSERT INTO web_sessions(id_hash, user_id, created_at, expires_at)"
                " VALUES ($1, $2, $3, $4)",
                token_hash,
                user_id,
                created_at,
                expires_at,
            )

    async def get_user_by_web_session(self, token_hash: bytes, now: str) -> asyncpg.Record | None:
        """Return the account behind an unexpired session cookie."""
        return await self._db.pool.fetchrow(
            "SELECT u.id, u.email, u.created_at FROM web_sessions s"
            " JOIN users u ON u.id = s.user_id"
            " WHERE s.id_hash = $1 AND s.expires_at > $2",
            token_hash,
            now,
        )

    async def delete_web_session(self, token_hash: bytes) -> None:
        """Remove one session row."""
        await self._db.pool.execute("DELETE FROM web_sessions WHERE id_hash = $1", token_hash)

    # ---- app tokens ----

    async def create_app_token(
        self, user_id: str, token_hash: bytes, created_at: str, expires_at: str
    ) -> None:
        """Mint an app token and delete expired tokens atomically."""
        async with self._transaction() as transaction:
            await self._ensure_team_membership(transaction, user_id)
            await transaction.execute("DELETE FROM app_tokens WHERE expires_at <= $1", created_at)
            await transaction.execute(
                "INSERT INTO app_tokens(token_hash, user_id, created_at, expires_at)"
                " VALUES ($1, $2, $3, $4)",
                token_hash,
                user_id,
                created_at,
                expires_at,
            )

    async def get_user_by_app_token(self, token_hash: bytes, now: str) -> asyncpg.Record | None:
        """Return the account behind an unexpired app token."""
        return await self._db.pool.fetchrow(
            "SELECT u.id, u.email, u.created_at FROM app_tokens t"
            " JOIN users u ON u.id = t.user_id"
            " WHERE t.token_hash = $1 AND t.expires_at > $2",
            token_hash,
            now,
        )

    async def delete_app_token(self, token_hash: bytes) -> bool:
        """Revoke one app token; return False when it is already absent."""
        deleted = await self._db.pool.fetchval(
            "DELETE FROM app_tokens WHERE token_hash = $1 RETURNING true", token_hash
        )
        return deleted is True

    async def app_token_expires_at(self, token_hash: bytes, now: str) -> str | None:
        """Return the expiry of one currently valid personal access token."""
        return await self._db.pool.fetchval(
            "SELECT expires_at FROM app_tokens WHERE token_hash = $1 AND expires_at > $2",
            token_hash,
            now,
        )

    # ---- device codes ----

    async def create_device_code(
        self,
        code_hash: bytes,
        user_code_hash: bytes,
        device_name: str,
        created_at: str,
        expires_at: str,
    ) -> None:
        """Register an authorization request after deleting expired codes."""
        async with self._transaction() as transaction:
            await transaction.execute("DELETE FROM device_codes WHERE expires_at <= $1", created_at)
            await transaction.execute(
                "INSERT INTO device_codes("
                "code_hash, user_code_hash, device_name, status, user_id, created_at, expires_at)"
                " VALUES ($1, $2, $3, 'pending', NULL, $4, $5)",
                code_hash,
                user_code_hash,
                device_name,
                created_at,
                expires_at,
            )

    async def get_pending_device_code(
        self, user_code_hash: bytes, now: str
    ) -> asyncpg.Record | None:
        """Return a pending, unexpired code by its user-code digest."""
        return await self._db.pool.fetchrow(
            "SELECT device_name, expires_at FROM device_codes"
            " WHERE user_code_hash = $1 AND status = 'pending' AND expires_at > $2",
            user_code_hash,
            now,
        )

    async def approve_device_code(self, user_code_hash: bytes, user_id: str, now: str) -> str:
        """Approve a pending code and return ``ok``, ``unknown``, ``expired``, or ``used``."""
        async with self._transaction() as transaction:
            row = await transaction.fetchrow(
                "SELECT status, expires_at FROM device_codes WHERE user_code_hash = $1 FOR UPDATE",
                user_code_hash,
            )
            if row is None:
                return "unknown"
            if row["expires_at"] <= now:
                return "expired"
            if row["status"] != "pending":
                return "used"
            await transaction.execute(
                "UPDATE device_codes SET status = 'approved', user_id = $1"
                " WHERE user_code_hash = $2",
                user_id,
                user_code_hash,
            )
            return "ok"

    async def get_device_code(self, code_hash: bytes, now: str) -> asyncpg.Record | None:
        """Return an unexpired code row by its device-code digest."""
        return await self._db.pool.fetchrow(
            "SELECT status, device_name, user_id, expires_at FROM device_codes"
            " WHERE code_hash = $1 AND expires_at > $2",
            code_hash,
            now,
        )

    async def consume_device_code(
        self,
        code_hash: bytes,
        now: str,
        token_hash: bytes,
        token_expires_at: str,
    ) -> AppLoginExchange | None:
        """Consume one approved device code and create its app token atomically."""
        async with self._transaction() as transaction:
            user = await transaction.fetchrow(
                "WITH consumed AS ("
                " DELETE FROM device_codes"
                " WHERE code_hash = $1 AND status = 'approved' AND expires_at > $2"
                " RETURNING user_id"
                ")"
                " SELECT users.id, users.email FROM consumed"
                " JOIN users ON users.id = consumed.user_id",
                code_hash,
                now,
            )
            if user is None:
                return None
            await self._ensure_team_membership(transaction, user["id"])
            await transaction.execute("DELETE FROM app_tokens WHERE expires_at <= $1", now)
            await transaction.execute(
                "INSERT INTO app_tokens(token_hash, user_id, created_at, expires_at)"
                " VALUES ($1, $2, $3, $4)",
                token_hash,
                user["id"],
                now,
                token_expires_at,
            )
            return AppLoginExchange(user_id=user["id"], email=user["email"])

    # ---- devices and services ----

    async def get_device_by_registration_key_hash(
        self, registration_key_hash: bytes
    ) -> asyncpg.Record | None:
        """Return the device holding one registration key digest."""
        return await self._db.pool.fetchrow(
            "SELECT id, user_id FROM devices WHERE registration_key_hash = $1",
            registration_key_hash,
        )

    async def register_reverse_token(
        self,
        *,
        pat_hash: bytes,
        registration_key_hash: bytes,
        reverse_token_hash: bytes,
        device_id: str,
        service_id: str,
        device_name: str,
        now: str,
    ) -> ReverseTokenRegistration:
        """Create one device and service or replace their reverse credential atomically."""
        async with self._transaction() as transaction:
            pat = await transaction.fetchrow(
                "SELECT user_id FROM app_tokens"
                " WHERE token_hash = $1 AND expires_at > $2 FOR SHARE",
                pat_hash,
                now,
            )
            if pat is None:
                return ReverseTokenRegistration(status="invalid_pat")
            await transaction.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea, 'hex'), 0))",
                registration_key_hash,
            )
            existing = await transaction.fetchrow(
                "SELECT d.id, d.user_id, s.id AS service_id"
                " FROM devices d JOIN services s ON s.device_id = d.id"
                " WHERE d.registration_key_hash = $1 FOR UPDATE OF d, s",
                registration_key_hash,
            )
            if existing is not None:
                if existing["user_id"] != pat["user_id"]:
                    return ReverseTokenRegistration(status="not_found")
                await transaction.execute(
                    "UPDATE devices SET token_hash = $1, name = $2 WHERE id = $3",
                    reverse_token_hash,
                    device_name,
                    existing["id"],
                )
                await transaction.execute(
                    "UPDATE services SET name = $1 WHERE id = $2",
                    device_name,
                    existing["service_id"],
                )
                return ReverseTokenRegistration(
                    status="replaced",
                    device_id=existing["id"],
                    service_id=existing["service_id"],
                )
            await transaction.execute(
                "INSERT INTO devices("
                "id, user_id, token_hash, registration_key_hash, name, created_at)"
                " VALUES ($1, $2, $3, $4, $5, $6)",
                device_id,
                pat["user_id"],
                reverse_token_hash,
                registration_key_hash,
                device_name,
                now,
            )
            await transaction.execute(
                "INSERT INTO services(id, device_id, user_id, name, created_at)"
                " VALUES ($1, $2, $3, $4, $5)",
                service_id,
                device_id,
                pat["user_id"],
                device_name,
                now,
            )
            return ReverseTokenRegistration(
                status="created", device_id=device_id, service_id=service_id
            )

    async def create_client_token(
        self,
        *,
        pat_hash: bytes,
        service_id: str,
        token_hash: bytes,
        now: str,
        requested_expires_at: str,
    ) -> ClientTokenIssue:
        """Create a short-lived credential after checking its PAT and service together."""
        async with self._transaction() as transaction:
            pat = await transaction.fetchrow(
                "SELECT user_id, expires_at FROM app_tokens"
                " WHERE token_hash = $1 AND expires_at > $2 FOR SHARE",
                pat_hash,
                now,
            )
            if pat is None:
                return ClientTokenIssue(status="invalid_pat")
            service = await transaction.fetchrow(
                "SELECT user_id FROM services WHERE id = $1 FOR SHARE", service_id
            )
            if service is None or service["user_id"] != pat["user_id"]:
                return ClientTokenIssue(status="not_found")
            expires_at = min(requested_expires_at, pat["expires_at"])
            await transaction.execute("DELETE FROM client_tokens WHERE expires_at <= $1", now)
            await transaction.execute(
                "INSERT INTO client_tokens(token_hash, pat_hash, service_id, expires_at)"
                " VALUES ($1, $2, $3, $4)",
                token_hash,
                pat_hash,
                service_id,
                expires_at,
            )
            return ClientTokenIssue(status="created", expires_at=expires_at)

    async def get_client_token(self, token_hash: bytes, now: str) -> asyncpg.Record | None:
        """Return one valid client credential while its parent PAT still exists."""
        return await self._db.pool.fetchrow(
            "SELECT c.pat_hash, c.service_id, c.expires_at, s.user_id"
            " FROM client_tokens c"
            " JOIN app_tokens p ON p.token_hash = c.pat_hash"
            " JOIN services s ON s.id = c.service_id"
            " WHERE c.token_hash = $1 AND c.expires_at > $2 AND p.expires_at > $2",
            token_hash,
            now,
        )

    async def client_token_is_valid(self, token_hash: bytes, now: str) -> bool:
        """Check one client credential after its active flow has been registered."""
        return await self.get_client_token(token_hash, now) is not None

    async def get_service(self, service_id: str) -> asyncpg.Record | None:
        """Return one service row by id."""
        return await self._db.pool.fetchrow(
            "SELECT id, device_id, user_id, name, created_at, last_seen_at FROM services"
            " WHERE id = $1",
            service_id,
        )

    async def get_service_by_device(self, device_id: str) -> asyncpg.Record | None:
        """Return the service associated with one device."""
        return await self._db.pool.fetchrow(
            "SELECT id, device_id, user_id, name, created_at, last_seen_at FROM services"
            " WHERE device_id = $1",
            device_id,
        )

    async def touch_service_last_seen(self, service_id: str, seen_at: str) -> None:
        """Record when the service most recently connected."""
        await self._db.pool.execute(
            "UPDATE services SET last_seen_at = $1 WHERE id = $2", seen_at, service_id
        )

    async def get_device(self, device_id: str) -> asyncpg.Record | None:
        """Return one device row by id."""
        return await self._db.pool.fetchrow(
            "SELECT id, user_id, name, created_at FROM devices WHERE id = $1", device_id
        )

    async def get_device_by_token_hash(self, token_hash: bytes) -> asyncpg.Record | None:
        """Return the device associated with a reverse-token digest."""
        return await self._db.pool.fetchrow(
            "SELECT id, user_id, token_hash, name, created_at FROM devices WHERE token_hash = $1",
            token_hash,
        )

    async def delete_device(self, device_id: str) -> str | None:
        """Delete a device and return the service id removed by the foreign-key cascade."""
        async with self._transaction() as transaction:
            service_id = await transaction.fetchval(
                "SELECT id FROM services WHERE device_id = $1", device_id
            )
            await transaction.execute("DELETE FROM devices WHERE id = $1", device_id)
            return service_id

    async def list_services_for_user(self, user_id: str) -> list[asyncpg.Record]:
        """Return the account's services sorted by name and id."""
        return list(
            await self._db.pool.fetch(
                "SELECT id, device_id, name, last_seen_at FROM services"
                " WHERE user_id = $1 ORDER BY name, id",
                user_id,
            )
        )

    # ---- rate limits ----

    async def hit_rate_limit(
        self, scope: str, subject_hash: bytes, window_started_at: str, limit: int
    ) -> bool:
        """Count one request in a fixed window and return whether it is allowed."""
        async with self._transaction() as transaction:
            await transaction.execute(
                "SELECT pg_advisory_xact_lock(8420, hashtext($1::text))", scope
            )
            await transaction.execute(
                "DELETE FROM rate_limits WHERE scope = $1 AND window_started_at < $2",
                scope,
                window_started_at,
            )
            attempts = await transaction.fetchval(
                "INSERT INTO rate_limits(scope, subject_hash, window_started_at, attempts)"
                " VALUES ($1, $2, $3, 1)"
                " ON CONFLICT(scope, subject_hash) DO UPDATE"
                " SET attempts = rate_limits.attempts + 1"
                " WHERE rate_limits.window_started_at = EXCLUDED.window_started_at"
                " AND rate_limits.attempts < $4"
                " RETURNING attempts",
                scope,
                subject_hash,
                window_started_at,
                limit,
            )
            return attempts is not None
