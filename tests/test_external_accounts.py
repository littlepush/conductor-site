"""External identity account tests for the schema version 2 transaction."""

from __future__ import annotations

import asyncio

import asyncpg
import pytest

from conductor_service.db import Database
from conductor_service.security import (
    hash_password,
    new_external_account_password,
    verify_password,
)
from conductor_service.store import Store

CREATED_AT = "2026-01-01T00:00:00.000Z"
ISSUER = "https://issuer.example"


async def _open_store(service_config) -> tuple[Database, Store]:
    db = Database(service_config.database_url)
    await db.connect()
    await db.init_schema()
    return db, Store(db)


def _credentials() -> tuple[str, bytes, bytes]:
    password = new_external_account_password()
    salt, digest = hash_password(password)
    return password, salt, digest


@pytest.mark.asyncio
async def test_external_account_uses_random_scrypt_credentials(service_config) -> None:
    """An external-only account stores a digest of a random 32-byte password."""
    password, salt, digest = _credentials()
    assert len(password) == 43
    assert "=" not in password
    assert password != new_external_account_password()

    db, store = await _open_store(service_config)
    try:
        result = await store.find_or_create_external_user(
            issuer=ISSUER,
            subject="subject-1",
            email="external@example.com",
            user_id="user-1",
            password_salt=salt,
            password_hash=digest,
            created_at=CREATED_AT,
        )
        assert result.status == "created"
        user = await store.get_user_by_email("external@example.com")
        assert user is not None
        assert verify_password(password, user["password_salt"], user["password_hash"])
        assert password.encode("utf-8") not in user["password_salt"] + user["password_hash"]
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_existing_external_identity_keeps_its_local_account(service_config) -> None:
    """A repeated identity returns the first account without changing its email."""
    _, salt, digest = _credentials()
    db, store = await _open_store(service_config)
    try:
        created = await store.find_or_create_external_user(
            issuer=ISSUER,
            subject="same-subject",
            email="first@example.com",
            user_id="user-1",
            password_salt=salt,
            password_hash=digest,
            created_at=CREATED_AT,
        )
        repeated = await store.find_or_create_external_user(
            issuer=ISSUER,
            subject="same-subject",
            email="changed@example.com",
            user_id="user-2",
            password_salt=salt,
            password_hash=digest,
            created_at=CREATED_AT,
        )
        assert created.status == "created"
        assert repeated.status == "existing"
        assert repeated.user_id == "user-1"
        assert repeated.email == "first@example.com"
        assert await store.get_user_by_email("changed@example.com") is None
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_existing_email_is_not_linked_to_new_external_identity(service_config) -> None:
    """A verified external email never links an existing password account automatically."""
    _, salt, digest = _credentials()
    db, store = await _open_store(service_config)
    try:
        assert await store.create_user("local-user", "shared@example.com", salt, digest, CREATED_AT)
        result = await store.find_or_create_external_user(
            issuer=ISSUER,
            subject="new-subject",
            email="shared@example.com",
            user_id="external-user",
            password_salt=salt,
            password_hash=digest,
            created_at=CREATED_AT,
        )
        assert result.status == "account_exists"
        assert result.user_id is None
        assert await store.get_user_by_external_identity(ISSUER, "new-subject") is None
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_concurrent_same_identity_returns_one_account(service_config) -> None:
    """Two first logins for one subject create one user and return its id to both."""
    _, salt, digest = _credentials()
    db, store = await _open_store(service_config)
    try:
        results = await asyncio.gather(
            store.find_or_create_external_user(
                issuer=ISSUER,
                subject="concurrent-subject",
                email="same@example.com",
                user_id="user-a",
                password_salt=salt,
                password_hash=digest,
                created_at=CREATED_AT,
            ),
            store.find_or_create_external_user(
                issuer=ISSUER,
                subject="concurrent-subject",
                email="same@example.com",
                user_id="user-b",
                password_salt=salt,
                password_hash=digest,
                created_at=CREATED_AT,
            ),
        )
        assert {result.status for result in results} == {"created", "existing"}
        assert len({result.user_id for result in results}) == 1
        assert await db.pool.fetchval("SELECT COUNT(*) FROM users") == 1
        assert await db.pool.fetchval("SELECT COUNT(*) FROM external_identities") == 1
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_concurrent_identities_with_same_email_create_one_account(service_config) -> None:
    """Different subjects racing for one email produce one account and one conflict."""
    _, salt, digest = _credentials()
    db, store = await _open_store(service_config)
    try:
        results = await asyncio.gather(
            *(
                store.find_or_create_external_user(
                    issuer=ISSUER,
                    subject=f"subject-{suffix}",
                    email="one@example.com",
                    user_id=f"user-{suffix}",
                    password_salt=salt,
                    password_hash=digest,
                    created_at=CREATED_AT,
                )
                for suffix in ("a", "b")
            )
        )
        assert {result.status for result in results} == {"created", "account_exists"}
        assert await db.pool.fetchval("SELECT COUNT(*) FROM users") == 1
        assert await db.pool.fetchval("SELECT COUNT(*) FROM external_identities") == 1
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_external_accounts_and_web_sessions_share_transaction_lock(service_config) -> None:
    """Concurrent external accounts and password sessions serialize on one connection."""
    _, salt, digest = _credentials()
    db, store = await _open_store(service_config)
    try:
        assert await store.create_user(
            "password-user", "password@example.com", salt, digest, CREATED_AT
        )
        operations = []
        for index in range(10):
            operations.extend(
                (
                    store.find_or_create_external_user(
                        issuer=ISSUER,
                        subject=f"mixed-subject-{index}",
                        email=f"mixed-{index}@example.com",
                        user_id=f"mixed-user-{index}",
                        password_salt=salt,
                        password_hash=digest,
                        created_at=CREATED_AT,
                    ),
                    store.create_web_session(
                        user_id="password-user",
                        token_hash=index.to_bytes(32),
                        created_at=CREATED_AT,
                        expires_at="2026-01-08T00:00:00.000Z",
                    ),
                )
            )

        results = await asyncio.gather(*operations)

        assert all(result.status == "created" for result in results[::2])
        assert await db.pool.fetchval("SELECT COUNT(*) FROM web_sessions") == 10
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_identity_insert_failure_rolls_back_new_user(service_config) -> None:
    """The user insert is removed when the matching identity insert fails."""
    _, salt, digest = _credentials()
    db, store = await _open_store(service_config)
    try:
        await db.pool.execute(
            "CREATE FUNCTION reject_external_identity() RETURNS trigger LANGUAGE plpgsql AS $$"
            " BEGIN RAISE EXCEPTION 'rejected for test'; END $$"
        )
        await db.pool.execute(
            "CREATE TRIGGER reject_external_identity BEFORE INSERT ON external_identities"
            " FOR EACH ROW EXECUTE FUNCTION reject_external_identity()"
        )
        with pytest.raises(asyncpg.PostgresError, match="rejected for test"):
            await store.find_or_create_external_user(
                issuer=ISSUER,
                subject="subject",
                email="rollback@example.com",
                user_id="rollback-user",
                password_salt=salt,
                password_hash=digest,
                created_at=CREATED_AT,
            )
        assert await store.get_user_by_email("rollback@example.com") is None
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_external_login_request_is_consumed_once(service_config) -> None:
    """A matching browser can consume a request once and receives its saved fields."""
    db, store = await _open_store(service_config)
    try:
        await store.create_external_login_request(
            state_hash=b"s" * 32,
            browser_hash=b"b" * 32,
            provider="oidc",
            issuer=ISSUER,
            client_id="client",
            verifier="v" * 43,
            nonce="n" * 43,
            next_path="/services",
            now="2026-01-01T00:00:00.000Z",
            expires_at="2026-01-01T00:10:00.000Z",
            app_state="s" * 43,
            app_code_challenge="c" * 43,
        )

        consumed = await store.consume_external_login_request(
            state_hash=b"s" * 32,
            browser_hash=b"b" * 32,
            provider="oidc",
            issuer=ISSUER,
            client_id="client",
            now="2026-01-01T00:05:00.000Z",
        )
        assert consumed is not None
        assert consumed.verifier == "v" * 43
        assert consumed.nonce == "n" * 43
        assert consumed.next_path == "/services"
        assert consumed.app_state == "s" * 43
        assert consumed.app_code_challenge == "c" * 43
        assert (
            await store.consume_external_login_request(
                state_hash=b"s" * 32,
                browser_hash=b"b" * 32,
                provider="oidc",
                issuer=ISSUER,
                client_id="client",
                now="2026-01-01T00:05:00.000Z",
            )
            is None
        )
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_wrong_browser_does_not_consume_external_login_request(service_config) -> None:
    """A binding mismatch leaves the request available to the browser that started it."""
    db, store = await _open_store(service_config)
    try:
        await store.create_external_login_request(
            state_hash=b"s" * 32,
            browser_hash=b"b" * 32,
            provider="github",
            issuer="https://github.com",
            client_id="client",
            verifier="v" * 43,
            nonce=None,
            next_path="/services",
            now="2026-01-01T00:00:00.000Z",
            expires_at="2026-01-01T00:10:00.000Z",
        )
        rejected = await store.consume_external_login_request(
            state_hash=b"s" * 32,
            browser_hash=b"x" * 32,
            provider="github",
            issuer="https://github.com",
            client_id="client",
            now="2026-01-01T00:05:00.000Z",
        )
        assert rejected is None
        accepted = await store.consume_external_login_request(
            state_hash=b"s" * 32,
            browser_hash=b"b" * 32,
            provider="github",
            issuer="https://github.com",
            client_id="client",
            now="2026-01-01T00:05:00.000Z",
        )
        assert accepted is not None
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_expired_external_login_requests_are_removed_on_create(service_config) -> None:
    """Creating a request deletes expired rows in the same transaction."""
    db, store = await _open_store(service_config)
    try:
        values = {
            "browser_hash": b"b" * 32,
            "provider": "google",
            "issuer": "https://accounts.google.com",
            "client_id": "client",
            "verifier": "v" * 43,
            "nonce": "n" * 43,
            "next_path": "/services",
        }
        await store.create_external_login_request(
            state_hash=b"x" * 32,
            now="2026-01-01T00:00:00.000Z",
            expires_at="2026-01-01T00:01:00.000Z",
            **values,
        )
        await store.create_external_login_request(
            state_hash=b"y" * 32,
            now="2026-01-01T00:02:00.000Z",
            expires_at="2026-01-01T00:12:00.000Z",
            **values,
        )
        rows = await db.pool.fetch("SELECT state_hash FROM external_login_requests")
        assert [row["state_hash"] for row in rows] == [b"y" * 32]
    finally:
        await db.close()
