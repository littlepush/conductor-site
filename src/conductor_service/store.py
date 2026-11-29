"""Store module."""

from __future__ import annotations

import asyncio
import hmac
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Literal

import aiosqlite

from conductor_service.db import Database


@dataclass(frozen=True)
class ConsumedDevice:
    """The outcome of a one-time device authorization consumption."""

    user_id: str
    account_email: str
    device_name: str
    device_id: str
    service_id: str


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


class Store:
    """All SQL access for the conductor service."""

    def __init__(self, db: Database) -> None:
        self._db = db
        self._transaction_lock = asyncio.Lock()

    @asynccontextmanager
    async def _transaction(self) -> AsyncIterator[aiosqlite.Connection]:
        """Run one explicit transaction at a time on the shared transaction connection."""
        async with self._transaction_lock:
            txn = self._db.txn_connection
            await txn.execute("BEGIN IMMEDIATE")
            try:
                yield txn
            except BaseException:
                await txn.execute("ROLLBACK")
                raise
            await txn.execute("COMMIT")

    # ---- users ----

    async def create_user(
        self, user_id: str, email: str, password_salt: bytes, password_hash: bytes, created_at: str
    ) -> bool:
        """Insert an account; False when the normalized email is already registered (UNIQUE)."""
        try:
            await self._db.connection.execute(
                "INSERT INTO users(id, email, password_salt, password_hash, created_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (user_id, email, password_salt, password_hash, created_at),
            )
        except sqlite3.IntegrityError:
            return False
        return True

    async def get_user_by_email(self, email: str) -> aiosqlite.Row | None:
        """The account row for a normalized email (None when absent)."""
        async with self._db.connection.execute(
            "SELECT id, email, password_salt, password_hash, created_at FROM users WHERE email = ?",
            (email,),
        ) as cursor:
            return await cursor.fetchone()

    async def get_user_by_external_identity(
        self, issuer: str, subject: str
    ) -> aiosqlite.Row | None:
        """The local account linked to an exact external issuer and subject."""
        async with self._db.connection.execute(
            "SELECT u.id, u.email, u.created_at FROM external_identities i"
            " JOIN users u ON u.id = i.user_id"
            " WHERE i.issuer = ? AND i.subject = ?",
            (issuer, subject),
        ) as cursor:
            return await cursor.fetchone()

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
        """Find an external identity or create its user and link in one transaction.

        The caller supplies an already validated and normalized email plus
        credentials derived from a random password. An existing identity
        always keeps its current local email. A matching email without this
        identity returns ``account_exists`` and is never linked automatically.
        """
        async with self._transaction() as txn:
            async with txn.execute(
                "SELECT u.id, u.email FROM external_identities i"
                " JOIN users u ON u.id = i.user_id"
                " WHERE i.issuer = ? AND i.subject = ?",
                (issuer, subject),
            ) as cursor:
                identity_user = await cursor.fetchone()
            if identity_user is not None:
                result = ExternalAccountResult(
                    status="existing",
                    user_id=identity_user["id"],
                    email=identity_user["email"],
                )
            else:
                async with txn.execute("SELECT id FROM users WHERE email = ?", (email,)) as cursor:
                    email_user = await cursor.fetchone()
                if email_user is not None:
                    result = ExternalAccountResult(
                        status="account_exists", user_id=None, email=email
                    )
                else:
                    await txn.execute(
                        "INSERT INTO users(id, email, password_salt, password_hash, created_at)"
                        " VALUES (?, ?, ?, ?, ?)",
                        (user_id, email, password_salt, password_hash, created_at),
                    )
                    await txn.execute(
                        "INSERT INTO external_identities(issuer, subject, user_id, created_at)"
                        " VALUES (?, ?, ?, ?)",
                        (issuer, subject, user_id, created_at),
                    )
                    result = ExternalAccountResult(status="created", user_id=user_id, email=email)
        return result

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
    ) -> None:
        """Store one authorization request after deleting expired requests."""
        async with self._transaction() as txn:
            await txn.execute("DELETE FROM external_login_requests WHERE expires_at <= ?", (now,))
            await txn.execute(
                "INSERT INTO external_login_requests("
                "state_hash, browser_hash, provider, issuer, client_id, verifier, nonce,"
                " next_path, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    state_hash,
                    browser_hash,
                    provider,
                    issuer,
                    client_id,
                    verifier,
                    nonce,
                    next_path,
                    expires_at,
                ),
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
        """Delete and return one matching unexpired authorization request.

        A request from another browser or provider does not consume the row.
        Expired rows and rows invalidated by a configuration change are deleted.
        """
        async with self._transaction() as txn:
            async with txn.execute(
                "SELECT browser_hash, provider, issuer, client_id, verifier, nonce,"
                " next_path, expires_at FROM external_login_requests WHERE state_hash = ?",
                (state_hash,),
            ) as cursor:
                row = await cursor.fetchone()
            if row is None:
                return None
            configuration_matches = (
                row["provider"] == provider
                and row["issuer"] == issuer
                and row["client_id"] == client_id
            )
            if row["expires_at"] <= now or not configuration_matches:
                await txn.execute(
                    "DELETE FROM external_login_requests WHERE state_hash = ?", (state_hash,)
                )
                return None
            if not hmac.compare_digest(row["browser_hash"], browser_hash):
                return None
            await txn.execute(
                "DELETE FROM external_login_requests WHERE state_hash = ?", (state_hash,)
            )
            return ExternalLoginRequest(
                provider=row["provider"],
                issuer=row["issuer"],
                client_id=row["client_id"],
                verifier=row["verifier"],
                nonce=row["nonce"],
                next_path=row["next_path"],
            )

    # ---- web sessions ----

    async def create_web_session(
        self, user_id: str, token_hash: bytes, created_at: str, expires_at: str
    ) -> None:
        """Mint a browser session; expired sessions are deleted in the same transaction (design doc §5)."""
        async with self._transaction() as txn:
            await txn.execute("DELETE FROM web_sessions WHERE expires_at <= ?", (created_at,))
            await txn.execute(
                "INSERT INTO web_sessions(id_hash, user_id, created_at, expires_at)"
                " VALUES (?, ?, ?, ?)",
                (token_hash, user_id, created_at, expires_at),
            )

    async def get_user_by_web_session(self, token_hash: bytes, now: str) -> aiosqlite.Row | None:
        """The account behind an unexpired session cookie (authentication read, design doc §5)."""
        async with self._db.connection.execute(
            "SELECT u.id, u.email, u.created_at FROM web_sessions s"
            " JOIN users u ON u.id = s.user_id"
            " WHERE s.id_hash = ? AND s.expires_at > ?",
            (token_hash, now),
        ) as cursor:
            return await cursor.fetchone()

    async def delete_web_session(self, token_hash: bytes) -> None:
        """Remove one session row (logout invalidates the credential immediately)."""
        await self._db.connection.execute(
            "DELETE FROM web_sessions WHERE id_hash = ?", (token_hash,)
        )

    # ---- app tokens ----

    async def create_app_token(
        self, user_id: str, token_hash: bytes, created_at: str, expires_at: str
    ) -> None:
        """Mint an iOS token; expired tokens are deleted in the same transaction (design doc §5)."""
        async with self._transaction() as txn:
            await txn.execute("DELETE FROM app_tokens WHERE expires_at <= ?", (created_at,))
            await txn.execute(
                "INSERT INTO app_tokens(token_hash, user_id, created_at, expires_at)"
                " VALUES (?, ?, ?, ?)",
                (token_hash, user_id, created_at, expires_at),
            )

    async def get_user_by_app_token(self, token_hash: bytes, now: str) -> aiosqlite.Row | None:
        """The account behind an unexpired iOS bearer token (authentication read)."""
        async with self._db.connection.execute(
            "SELECT u.id, u.email, u.created_at FROM app_tokens t"
            " JOIN users u ON u.id = t.user_id"
            " WHERE t.token_hash = ? AND t.expires_at > ?",
            (token_hash, now),
        ) as cursor:
            return await cursor.fetchone()

    async def delete_app_token(self, token_hash: bytes) -> bool:
        """Revoke one iOS token; False when the row is already gone."""
        cursor = await self._db.connection.execute(
            "DELETE FROM app_tokens WHERE token_hash = ?", (token_hash,)
        )
        return cursor.rowcount > 0

    # ---- device codes ----

    async def create_device_code(
        self,
        code_hash: bytes,
        user_code_hash: bytes,
        device_name: str,
        created_at: str,
        expires_at: str,
    ) -> None:
        """Register an authorization request; expired codes are deleted in the same transaction."""
        async with self._transaction() as txn:
            await txn.execute("DELETE FROM device_codes WHERE expires_at <= ?", (created_at,))
            await txn.execute(
                "INSERT INTO device_codes"
                "(code_hash, user_code_hash, device_name, status, user_id, created_at, expires_at)"
                " VALUES (?, ?, ?, 'pending', NULL, ?, ?)",
                (code_hash, user_code_hash, device_name, created_at, expires_at),
            )

    async def get_pending_device_code(
        self, user_code_hash: bytes, now: str
    ) -> aiosqlite.Row | None:
        """The pending, unexpired code behind a user code (the confirmation-page read)."""
        async with self._db.connection.execute(
            "SELECT device_name, expires_at FROM device_codes"
            " WHERE user_code_hash = ? AND status = 'pending' AND expires_at > ?",
            (user_code_hash, now),
        ) as cursor:
            return await cursor.fetchone()

    async def approve_device_code(self, user_code_hash: bytes, user_id: str, now: str) -> str:
        """Approve a pending code. Returns "ok", "unknown", "expired" or "used".

        The status guard sits inside the UPDATE, so two concurrent approvals
        can never both succeed; a lost race is reported as "used".
        """
        outcome = "unknown"
        async with self._transaction() as txn:
            async with txn.execute(
                "SELECT status, expires_at FROM device_codes WHERE user_code_hash = ?",
                (user_code_hash,),
            ) as cursor:
                row = await cursor.fetchone()
            if row is not None:
                if row["expires_at"] <= now:
                    outcome = "expired"
                elif row["status"] != "pending":
                    outcome = "used"
                else:
                    await txn.execute(
                        "UPDATE device_codes SET status = 'approved', user_id = ?"
                        " WHERE user_code_hash = ? AND status = 'pending'",
                        (user_id, user_code_hash),
                    )
                    outcome = "ok"
        return outcome

    async def get_device_code(self, code_hash: bytes, now: str) -> aiosqlite.Row | None:
        """An unexpired code row by its device code digest (the poll read)."""
        async with self._db.connection.execute(
            "SELECT status, device_name, user_id, expires_at FROM device_codes"
            " WHERE code_hash = ? AND expires_at > ?",
            (code_hash, now),
        ) as cursor:
            return await cursor.fetchone()

    async def consume_device_code(
        self,
        code_hash: bytes,
        now: str,
        device_id: str,
        device_token_hash: bytes,
        service_id: str,
        created_at: str,
    ) -> ConsumedDevice | None:
        """Consume an approved code and create the device and its service in one transaction.

        This is the design doc §5 atomic group: the first approved poll creates
        the ``devices`` row (holding the one device token digest) and the
        ``services`` row, deletes the code row, and only then reports success.
        None means the code was not in the approved, unexpired state anymore
        (the caller answers 404; the user starts a new authorization).
        """
        consumed: ConsumedDevice | None = None
        async with self._transaction() as txn:
            async with txn.execute(
                "SELECT device_name, user_id FROM device_codes"
                " WHERE code_hash = ? AND status = 'approved' AND expires_at > ?",
                (code_hash, now),
            ) as cursor:
                code_row = await cursor.fetchone()
            if code_row is not None and code_row["user_id"] is not None:
                async with txn.execute(
                    "SELECT email FROM users WHERE id = ?", (code_row["user_id"],)
                ) as cursor:
                    user_row = await cursor.fetchone()
                if user_row is not None:
                    user_id = code_row["user_id"]
                    device_name = code_row["device_name"]
                    await txn.execute(
                        "INSERT INTO devices(id, user_id, token_hash, name, created_at)"
                        " VALUES (?, ?, ?, ?, ?)",
                        (device_id, user_id, device_token_hash, device_name, created_at),
                    )
                    await txn.execute(
                        "INSERT INTO services(id, device_id, user_id, name, created_at, last_seen_at)"
                        " VALUES (?, ?, ?, ?, ?, NULL)",
                        (service_id, device_id, user_id, device_name, created_at),
                    )
                    await txn.execute("DELETE FROM device_codes WHERE code_hash = ?", (code_hash,))
                    consumed = ConsumedDevice(
                        user_id=user_id,
                        account_email=user_row["email"],
                        device_name=device_name,
                        device_id=device_id,
                        service_id=service_id,
                    )
        return consumed

    # ---- devices and services ----

    async def get_service(self, service_id: str) -> aiosqlite.Row | None:
        """One service row by id (None when absent; callers compare user_id for ownership)."""
        async with self._db.connection.execute(
            "SELECT id, device_id, user_id, name, created_at, last_seen_at FROM services"
            " WHERE id = ?",
            (service_id,),
        ) as cursor:
            return await cursor.fetchone()

    async def get_service_by_device(self, device_id: str) -> aiosqlite.Row | None:
        """The service behind a podium device (one service per device, design doc §5)."""
        async with self._db.connection.execute(
            "SELECT id, device_id, user_id, name, created_at, last_seen_at FROM services"
            " WHERE device_id = ?",
            (device_id,),
        ) as cursor:
            return await cursor.fetchone()

    async def touch_service_last_seen(self, service_id: str, seen_at: str) -> None:
        """Record that the service connected just now (the list's "last seen" value)."""
        await self._db.connection.execute(
            "UPDATE services SET last_seen_at = ? WHERE id = ?", (seen_at, service_id)
        )

    async def get_device(self, device_id: str) -> aiosqlite.Row | None:
        """One device row by id (None when absent)."""
        async with self._db.connection.execute(
            "SELECT id, user_id, name, created_at FROM devices WHERE id = ?", (device_id,)
        ) as cursor:
            return await cursor.fetchone()

    async def get_device_by_token_hash(self, token_hash: bytes) -> aiosqlite.Row | None:
        """The device behind a device token digest (podium identity, design doc §5)."""
        async with self._db.connection.execute(
            "SELECT id, user_id, name, created_at FROM devices WHERE token_hash = ?",
            (token_hash,),
        ) as cursor:
            return await cursor.fetchone()

    async def delete_device(self, device_id: str) -> str | None:
        """Delete a device; the FK cascade removes its service. Returns the removed service id.

        The live connection (if any) is closed by the caller using the
        returned service id; the list never keeps a service that cannot
        connect again (design doc §5).
        """
        service_id: str | None = None
        async with self._transaction() as txn:
            async with txn.execute(
                "SELECT id FROM services WHERE device_id = ?", (device_id,)
            ) as cursor:
                row = await cursor.fetchone()
            if row is not None:
                service_id = row["id"]
            await txn.execute("DELETE FROM devices WHERE id = ?", (device_id,))
        return service_id

    async def list_services_for_user(self, user_id: str) -> list[aiosqlite.Row]:
        """The account's services, sorted by name then id (design doc §6)."""
        async with self._db.connection.execute(
            "SELECT id, device_id, name, last_seen_at FROM services"
            " WHERE user_id = ? ORDER BY name, id",
            (user_id,),
        ) as cursor:
            return list(await cursor.fetchall())

    # ---- rate limits ----

    async def hit_rate_limit(
        self, scope: str, subject_hash: bytes, window_started_at: str, limit: int
    ) -> bool:
        """Count one request in its fixed window; False when the window is already exhausted.

        Runs as one transaction (design doc §5): earlier-window rows of this
        scope are deleted here, the current row is read and incremented here,
        so concurrent requests cannot slip past the limit. Requests count on
        arrival, successful or not (design doc §6).
        """
        allowed = False
        async with self._transaction() as txn:
            await txn.execute(
                "DELETE FROM rate_limits WHERE scope = ? AND window_started_at < ?",
                (scope, window_started_at),
            )
            async with txn.execute(
                "SELECT attempts FROM rate_limits"
                " WHERE scope = ? AND subject_hash = ? AND window_started_at = ?",
                (scope, subject_hash, window_started_at),
            ) as cursor:
                row = await cursor.fetchone()
            if row is None:
                await txn.execute(
                    "INSERT INTO rate_limits(scope, subject_hash, window_started_at, attempts)"
                    " VALUES (?, ?, ?, 1)",
                    (scope, subject_hash, window_started_at),
                )
                allowed = True
            elif row["attempts"] < limit:
                await txn.execute(
                    "UPDATE rate_limits SET attempts = attempts + 1"
                    " WHERE scope = ? AND subject_hash = ?",
                    (scope, subject_hash),
                )
                allowed = True
        return allowed
