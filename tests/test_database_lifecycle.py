"""PostgreSQL schema creation, verification, rollback, and restart tests."""

from __future__ import annotations

import socket

import asyncpg
import pytest

from conductor_service import db as database_module
from conductor_service.db import TABLE_NAMES, Database, DatabaseSchemaError
from conductor_service.store import Store

EXPECTED_COLUMNS = {
    "meta": (("key", "text", False), ("value", "text", False)),
    "users": (
        ("id", "text", False),
        ("email", "text", False),
        ("password_salt", "bytea", False),
        ("password_hash", "bytea", False),
        ("created_at", "text", False),
    ),
    "web_sessions": (
        ("id_hash", "bytea", False),
        ("user_id", "text", False),
        ("created_at", "text", False),
        ("expires_at", "text", False),
    ),
    "app_tokens": (
        ("token_hash", "bytea", False),
        ("user_id", "text", False),
        ("created_at", "text", False),
        ("expires_at", "text", False),
    ),
    "device_codes": (
        ("code_hash", "bytea", False),
        ("user_code_hash", "bytea", False),
        ("device_name", "text", False),
        ("status", "text", False),
        ("user_id", "text", True),
        ("created_at", "text", False),
        ("expires_at", "text", False),
    ),
    "devices": (
        ("id", "text", False),
        ("user_id", "text", False),
        ("token_hash", "bytea", False),
        ("name", "text", False),
        ("created_at", "text", False),
    ),
    "services": (
        ("id", "text", False),
        ("device_id", "text", False),
        ("user_id", "text", False),
        ("name", "text", False),
        ("created_at", "text", False),
        ("last_seen_at", "text", True),
    ),
    "rate_limits": (
        ("scope", "text", False),
        ("subject_hash", "bytea", False),
        ("window_started_at", "text", False),
        ("attempts", "integer", False),
    ),
    "external_identities": (
        ("issuer", "text", False),
        ("subject", "text", False),
        ("user_id", "text", False),
        ("created_at", "text", False),
    ),
    "external_login_requests": (
        ("state_hash", "bytea", False),
        ("browser_hash", "bytea", False),
        ("provider", "text", False),
        ("issuer", "text", False),
        ("client_id", "text", False),
        ("verifier", "text", False),
        ("nonce", "text", True),
        ("next_path", "text", False),
        ("expires_at", "text", False),
    ),
}

EXPECTED_INDEXES = {
    "meta_pkey",
    "users_pkey",
    "users_email_key",
    "web_sessions_pkey",
    "idx_web_sessions_user",
    "app_tokens_pkey",
    "idx_app_tokens_user",
    "device_codes_pkey",
    "device_codes_user_code_hash_key",
    "devices_pkey",
    "devices_token_hash_key",
    "idx_devices_user",
    "services_pkey",
    "services_device_id_key",
    "idx_services_user",
    "rate_limits_pkey",
    "external_identities_pkey",
    "idx_external_identities_user",
    "external_login_requests_pkey",
    "idx_external_login_requests_expires",
}

EXPECTED_FOREIGN_KEYS = {
    "web_sessions_user_id_fkey": "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE",
    "app_tokens_user_id_fkey": "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE",
    "device_codes_user_id_fkey": "FOREIGN KEY (user_id) REFERENCES users(id)",
    "devices_user_id_fkey": "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE",
    "services_device_id_fkey": "FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE",
    "services_user_id_fkey": "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE",
    "external_identities_user_id_fkey": (
        "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE"
    ),
}


async def _initialized_database(database_url: str) -> Database:
    """Open one database and create or verify its schema."""
    database = Database(database_url)
    await database.connect()
    await database.init_schema()
    return database


@pytest.mark.asyncio
async def test_empty_database_creates_exact_schema_and_second_start_is_safe(
    database_url: str,
) -> None:
    """An empty database receives all fields, indexes, references, and version data."""
    database = await _initialized_database(database_url)
    try:
        columns = await database.pool.fetch(
            """
            SELECT table_name, column_name, data_type, is_nullable,
                   collation_name, column_default
            FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = ANY($1::text[])
            ORDER BY table_name, ordinal_position
            """,
            sorted(TABLE_NAMES),
        )
        actual_columns: dict[str, list[tuple[str, str, bool]]] = {}
        for row in columns:
            actual_columns.setdefault(row["table_name"], []).append(
                (row["column_name"], row["data_type"], row["is_nullable"] == "YES")
            )
            assert row["column_default"] is None
            if row["data_type"] == "text":
                assert row["collation_name"] == "C"
        assert {name: tuple(value) for name, value in actual_columns.items()} == EXPECTED_COLUMNS

        indexes = await database.pool.fetch(
            "SELECT indexname FROM pg_catalog.pg_indexes WHERE schemaname = 'public'"
        )
        assert {row["indexname"] for row in indexes} == EXPECTED_INDEXES

        foreign_keys = await database.pool.fetch(
            """
            SELECT conname, pg_get_constraintdef(oid) AS definition
            FROM pg_catalog.pg_constraint
            WHERE contype = 'f' AND connamespace = 'public'::regnamespace
            """
        )
        assert {row["conname"]: row["definition"] for row in foreign_keys} == (
            EXPECTED_FOREIGN_KEYS
        )
        assert (
            await database.pool.fetchval("SELECT value FROM meta WHERE key = 'schema_version'")
            == "1"
        )
    finally:
        await database.close()

    reopened = await _initialized_database(database_url)
    await reopened.close()


@pytest.mark.asyncio
async def test_schema_creation_failure_rolls_back_every_table(
    database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed statement leaves an empty database ready for a later retry."""
    original = database_module._SCHEMA_STATEMENTS
    monkeypatch.setattr(
        database_module,
        "_SCHEMA_STATEMENTS",
        original[:3] + ("CREATE TABLE",) + original[3:],
    )
    database = Database(database_url)
    await database.connect()
    try:
        with pytest.raises(asyncpg.PostgresError):
            await database.init_schema()
        names = await database.pool.fetch(
            """
            SELECT c.relname
            FROM pg_catalog.pg_class AS c
            JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relname = ANY($1::text[])
            """,
            sorted(TABLE_NAMES),
        )
        assert names == []
    finally:
        await database.close()

    monkeypatch.setattr(database_module, "_SCHEMA_STATEMENTS", original)
    retried = await _initialized_database(database_url)
    await retried.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("existing_object", ["table", "view"])
async def test_existing_business_name_without_meta_is_rejected(
    database_url: str, existing_object: str
) -> None:
    """A business table or same-named non-table cannot be treated as an empty database."""
    connection = await asyncpg.connect(database_url)
    try:
        if existing_object == "table":
            await connection.execute("CREATE TABLE users(id text)")
        else:
            await connection.execute("CREATE VIEW users AS SELECT 'id'::text AS id")
    finally:
        await connection.close()
    database = Database(database_url)
    await database.connect()
    try:
        with pytest.raises(DatabaseSchemaError, match="incomplete"):
            await database.init_schema()
    finally:
        await database.close()


@pytest.mark.asyncio
async def test_existing_schema_with_missing_business_table_is_rejected(database_url: str) -> None:
    """An existing version record does not permit a missing business table."""
    database = await _initialized_database(database_url)
    await database.pool.execute("DROP TABLE web_sessions")
    with pytest.raises(DatabaseSchemaError, match="web_sessions"):
        await database.init_schema()
    await database.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("version_sql", "message"),
    [
        ("DELETE FROM meta WHERE key = 'schema_version'", "no schema_version"),
        ("UPDATE meta SET value = '999' WHERE key = 'schema_version'", "not supported"),
    ],
)
async def test_missing_or_unknown_schema_version_is_rejected(
    database_url: str, version_sql: str, message: str
) -> None:
    """Every existing complete schema must record the one supported version."""
    database = await _initialized_database(database_url)
    await database.pool.execute(version_sql)
    with pytest.raises(DatabaseSchemaError, match=message):
        await database.init_schema()
    await database.close()


@pytest.mark.asyncio
async def test_database_unavailable_fails_connection() -> None:
    """The database wrapper does not continue when PostgreSQL cannot be reached."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = int(listener.getsockname()[1])
    database = Database(f"postgresql://postgres@127.0.0.1:{port}/missing")
    with pytest.raises(OSError):
        await database.connect()


@pytest.mark.asyncio
async def test_restart_preserves_account_and_credentials(database_url: str) -> None:
    """Accounts and every credential type remain usable after the pool is reopened."""
    now = "2026-01-02T03:04:05.000Z"
    later = "2027-01-02T03:04:05.000Z"
    database = await _initialized_database(database_url)
    store = Store(database)
    assert await store.create_user("user-1", "user@example.com", b"salt", b"hash", now)
    await store.create_web_session("user-1", b"web", now, later)
    await store.create_app_token("user-1", b"app", now, later)
    await database.pool.execute(
        "INSERT INTO devices(id, user_id, token_hash, name, created_at)"
        " VALUES ($1, $2, $3, $4, $5)",
        "device-1",
        "user-1",
        b"device",
        "Desktop",
        now,
    )
    await database.close()

    reopened = await _initialized_database(database_url)
    store = Store(reopened)
    try:
        user = await store.get_user_by_email("user@example.com")
        assert user is not None
        assert bytes(user["password_salt"]) == b"salt"
        assert bytes(user["password_hash"]) == b"hash"
        assert await store.get_user_by_web_session(b"web", now) is not None
        assert await store.get_user_by_app_token(b"app", now) is not None
        assert await store.get_device_by_token_hash(b"device") is not None
    finally:
        await reopened.close()
