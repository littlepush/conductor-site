"""PostgreSQL schema creation, verification, rollback, and restart tests."""

from __future__ import annotations

import re
import socket
from pathlib import Path

import asyncpg
import pytest

from conductor_service import db as database_module
from conductor_service.db import TABLE_NAMES, Database, DatabaseSchemaError
from conductor_service.store import Store

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]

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
        ("registration_key_hash", "bytea", False),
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
    "client_tokens": (
        ("token_hash", "bytea", False),
        ("pat_hash", "bytea", False),
        ("service_id", "text", False),
        ("expires_at", "text", False),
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
        ("app_state", "text", True),
        ("app_code_challenge", "text", True),
        ("expires_at", "text", False),
    ),
    "app_login_codes": (
        ("code_hash", "bytea", False),
        ("user_id", "text", False),
        ("code_challenge", "text", False),
        ("expires_at", "text", False),
    ),
}

EXPECTED_INDEXES = {
    "meta_pkey": (("key",), True),
    "users_pkey": (("id",), True),
    "users_email_key": (("email",), True),
    "web_sessions_pkey": (("id_hash",), True),
    "idx_web_sessions_user": (("user_id",), False),
    "app_tokens_pkey": (("token_hash",), True),
    "idx_app_tokens_user": (("user_id",), False),
    "device_codes_pkey": (("code_hash",), True),
    "device_codes_user_code_hash_key": (("user_code_hash",), True),
    "devices_pkey": (("id",), True),
    "devices_token_hash_key": (("token_hash",), True),
    "devices_registration_key_hash_key": (("registration_key_hash",), True),
    "idx_devices_user": (("user_id",), False),
    "services_pkey": (("id",), True),
    "services_device_id_key": (("device_id",), True),
    "idx_services_user": (("user_id", "name", "id"), False),
    "client_tokens_pkey": (("token_hash",), True),
    "idx_client_tokens_pat": (("pat_hash",), False),
    "idx_client_tokens_service": (("service_id",), False),
    "idx_client_tokens_expires": (("expires_at",), False),
    "rate_limits_pkey": (("scope", "subject_hash"), True),
    "external_identities_pkey": (("issuer", "subject"), True),
    "idx_external_identities_user": (("user_id",), False),
    "external_login_requests_pkey": (("state_hash",), True),
    "idx_external_login_requests_expires": (("expires_at",), False),
    "app_login_codes_pkey": (("code_hash",), True),
    "idx_app_login_codes_expires": (("expires_at",), False),
}

EXPECTED_FOREIGN_KEYS = {
    "web_sessions_user_id_fkey": "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE",
    "app_tokens_user_id_fkey": "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE",
    "device_codes_user_id_fkey": "FOREIGN KEY (user_id) REFERENCES users(id)",
    "devices_user_id_fkey": "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE",
    "services_device_id_fkey": "FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE",
    "services_user_id_fkey": "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE",
    "client_tokens_pat_hash_fkey": (
        "FOREIGN KEY (pat_hash) REFERENCES app_tokens(token_hash) ON DELETE CASCADE"
    ),
    "client_tokens_service_id_fkey": (
        "FOREIGN KEY (service_id) REFERENCES services(id) ON DELETE CASCADE"
    ),
    "external_identities_user_id_fkey": (
        "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE"
    ),
    "app_login_codes_user_id_fkey": (
        "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE"
    ),
}

EXPECTED_CHECK_CONSTRAINTS = {
    "device_codes_status_check",
    "external_login_requests_state_hash_check",
    "external_login_requests_browser_hash_check",
    "external_login_requests_provider_check",
    "external_login_requests_verifier_check",
    "external_login_requests_nonce_check",
    "external_login_requests_app_fields_check",
    "app_login_codes_code_hash_check",
    "app_login_codes_code_challenge_check",
    "devices_registration_key_hash_check",
    "client_tokens_token_hash_check",
}


async def _initialized_database(database_url: str) -> Database:
    """Open one database and create or verify its schema."""
    database = Database(database_url)
    await database.connect()
    await database.init_schema()
    return database


async def _insert_external_login_request(
    database: Database,
    marker: int,
    *,
    state_hash: bytes | None = None,
    browser_hash: bytes = b"b" * 32,
    provider: str = "google",
    verifier: str = "v" * 43,
    nonce: str | None = None,
    app_state: str | None = None,
    app_code_challenge: str | None = None,
) -> None:
    await database.pool.execute(
        "INSERT INTO external_login_requests("
        "state_hash, browser_hash, provider, issuer, client_id, verifier, nonce,"
        " next_path, app_state, app_code_challenge, expires_at)"
        " VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        state_hash if state_hash is not None else bytes([marker]) * 32,
        browser_hash,
        provider,
        "https://issuer.example",
        "client-id",
        verifier,
        nonce,
        "/",
        app_state,
        app_code_challenge,
        "2027-01-02T03:04:05.000Z",
    )


async def _assert_external_login_request_rejected(
    database: Database,
    constraint_name: str,
    marker: int,
    *,
    state_hash: bytes | None = None,
    browser_hash: bytes = b"b" * 32,
    provider: str = "google",
    verifier: str = "v" * 43,
    nonce: str | None = None,
    app_state: str | None = None,
    app_code_challenge: str | None = None,
) -> None:
    with pytest.raises(asyncpg.CheckViolationError) as error:
        await _insert_external_login_request(
            database,
            marker,
            state_hash=state_hash,
            browser_hash=browser_hash,
            provider=provider,
            verifier=verifier,
            nonce=nonce,
            app_state=app_state,
            app_code_challenge=app_code_challenge,
        )
    assert error.value.constraint_name == constraint_name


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
            if row["table_name"] in EXPECTED_COLUMNS:
                assert row["column_default"] is None
            if row["data_type"] == "text":
                assert row["collation_name"] == "C"
        assert set(actual_columns) == TABLE_NAMES
        assert {name: tuple(actual_columns[name]) for name in EXPECTED_COLUMNS} == EXPECTED_COLUMNS

        indexes = await database.pool.fetch(
            """
            SELECT index_table.relname AS index_name, index_record.indisunique,
                   array_agg(column_record.attname ORDER BY index_column.ordinality)
                       AS column_names
            FROM pg_catalog.pg_index AS index_record
            JOIN pg_catalog.pg_class AS table_record
              ON table_record.oid = index_record.indrelid
            JOIN pg_catalog.pg_namespace AS namespace_record
              ON namespace_record.oid = table_record.relnamespace
            JOIN pg_catalog.pg_class AS index_table
              ON index_table.oid = index_record.indexrelid
            CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY
              AS index_column(attnum, ordinality)
            JOIN pg_catalog.pg_attribute AS column_record
              ON column_record.attrelid = table_record.oid
             AND column_record.attnum = index_column.attnum
            WHERE namespace_record.nspname = 'public'
              AND table_record.relname = ANY($1::text[])
            GROUP BY index_table.relname, index_record.indisunique
            """,
            sorted(TABLE_NAMES),
        )
        actual_indexes = {
            row["index_name"]: (tuple(row["column_names"]), row["indisunique"]) for row in indexes
        }
        assert {name: actual_indexes[name] for name in EXPECTED_INDEXES} == EXPECTED_INDEXES

        foreign_keys = await database.pool.fetch(
            """
            SELECT conname, pg_get_constraintdef(oid) AS definition
            FROM pg_catalog.pg_constraint
            WHERE contype = 'f' AND connamespace = 'public'::regnamespace
            """
        )
        actual_foreign_keys = {row["conname"]: row["definition"] for row in foreign_keys}
        assert {
            name: actual_foreign_keys[name] for name in EXPECTED_FOREIGN_KEYS
        } == EXPECTED_FOREIGN_KEYS

        check_constraints = await database.pool.fetch(
            """
            SELECT conname
            FROM pg_catalog.pg_constraint
            WHERE contype = 'c' AND connamespace = 'public'::regnamespace
            """
        )
        assert {row["conname"] for row in check_constraints} >= EXPECTED_CHECK_CONSTRAINTS
        assert (
            await database.pool.fetchval("SELECT value FROM meta WHERE key = 'schema_version'")
            == "6"
        )
    finally:
        await database.close()

    reopened = await _initialized_database(database_url)
    await reopened.close()


@pytest.mark.asyncio
async def test_change_scripts_upgrade_version_one_schema(database_url: str) -> None:
    """The recorded SQL changes produce the structure accepted by version 6."""
    initial = REPOSITORY_ROOT / "database/changes/20261129_0001_initial_schema.sql"
    app_login_codes = REPOSITORY_ROOT / "database/changes/20261201_0002_app_login_codes.sql"
    service_tokens = REPOSITORY_ROOT / "database/changes/20261201_0003_service_tokens.sql"
    team_foundation = REPOSITORY_ROOT / "database/changes/20261208_0004_team_foundation.sql"
    runtime_image_config = (
        REPOSITORY_ROOT / "database/changes/20261210_0005_runtime_image_config.sql"
    )
    team_memberships = REPOSITORY_ROOT / "database/changes/20261210_0006_team_memberships.sql"
    connection = await asyncpg.connect(database_url)
    try:
        await connection.execute(initial.read_text(encoding="utf-8"))
        await connection.execute(app_login_codes.read_text(encoding="utf-8"))
        await connection.execute(service_tokens.read_text(encoding="utf-8"))
        await connection.execute(team_foundation.read_text(encoding="utf-8"))
        await connection.execute(runtime_image_config.read_text(encoding="utf-8"))
        await connection.execute(team_memberships.read_text(encoding="utf-8"))
    finally:
        await connection.close()

    database = Database(database_url)
    await database.connect()
    try:
        await database.init_schema()
        assert (
            await database.pool.fetchval("SELECT value FROM meta WHERE key = 'schema_version'")
            == "6"
        )
        assert await database.pool.fetchval("SELECT to_regclass('public.app_login_codes')") == (
            "app_login_codes"
        )
        assert await database.pool.fetchval("SELECT COUNT(*) FROM schema_migrations") == 6
    finally:
        await database.close()


@pytest.mark.asyncio
async def test_team_reset_removes_old_business_rows_and_is_safe_to_repeat(
    database_url: str,
) -> None:
    """The version-6 reset keeps Site users and does not reset new Team rows on retry."""
    changes = REPOSITORY_ROOT / "database" / "changes"
    team_foundation = (changes / "20261208_0004_team_foundation.sql").read_text()
    team_foundation = re.sub(
        r"CREATE TABLE team_memberships \(.*?"
        r"ON team_memberships\(user_id, created_at DESC, team_id DESC\);\n\n",
        "",
        team_foundation,
        flags=re.DOTALL,
    )
    team_foundation = team_foundation.replace(
        "CREATE TABLE teams (\n"
        "    id         UUID PRIMARY KEY,\n"
        '    name       TEXT COLLATE "C" NOT NULL CHECK(length(name) BETWEEN 1 AND 80),\n'
        "    created_at TIMESTAMPTZ NOT NULL\n"
        ");",
        "CREATE TABLE teams (\n"
        "    id UUID PRIMARY KEY,\n"
        '    name TEXT COLLATE "C" NOT NULL CHECK(length(name) BETWEEN 1 AND 80),\n'
        '    owner_user_id TEXT COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE RESTRICT,\n'
        "    created_at TIMESTAMPTZ NOT NULL\n"
        ");\n\n"
        "CREATE INDEX idx_teams_owner ON teams(owner_user_id, created_at DESC, id DESC);",
    )
    old_foundation = team_foundation.replace("Team", "Enterprise").replace("team", "enterprise")
    old_runtime_config = (
        (changes / "20261210_0005_runtime_image_config.sql")
        .read_text()
        .replace("Team", "Enterprise")
        .replace("team", "enterprise")
    )
    reset = (changes / "20261210_0006_team_memberships.sql").read_text()

    connection = await asyncpg.connect(database_url)
    try:
        for name in (
            "20261129_0001_initial_schema.sql",
            "20261201_0002_app_login_codes.sql",
            "20261201_0003_service_tokens.sql",
        ):
            await connection.execute((changes / name).read_text())
        await connection.execute(old_foundation)
        await connection.execute(old_runtime_config)
        await connection.execute(
            "INSERT INTO users(id, email, password_salt, password_hash, created_at)"
            " VALUES ('retained-user', 'retained@example.com', '\\x01', '\\x02',"
            " '2026-01-02T03:04:05.000Z')"
        )
        await connection.execute(
            "INSERT INTO enterprises(id, name, owner_user_id, created_at)"
            " VALUES (gen_random_uuid(), 'Discarded', 'retained-user', CURRENT_TIMESTAMP)"
        )

        await connection.execute(reset)
        assert (
            await connection.fetchval("SELECT value FROM meta WHERE key = 'schema_version'") == "6"
        )
        assert await connection.fetchval("SELECT to_regclass('public.enterprises')") is None
        membership = await connection.fetchrow(
            "SELECT t.id, t.name, m.role FROM team_memberships m"
            " JOIN teams t ON t.id = m.team_id WHERE m.user_id = 'retained-user'"
        )
        assert membership["name"] == "user_default_team"
        assert membership["role"] == "owner"

        await connection.execute(
            "UPDATE teams SET name = 'Kept Team' WHERE id = $1", membership["id"]
        )
        await connection.execute(reset)
        assert (
            await connection.fetchval("SELECT name FROM teams WHERE id = $1", membership["id"])
            == "Kept Team"
        )
        assert await connection.fetchval("SELECT COUNT(*) FROM teams") == 1
        old_names = await connection.fetch(
            "SELECT c.relname, c.relkind FROM pg_catalog.pg_class c"
            " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
            " WHERE n.nspname = 'public' AND c.relname LIKE '%enterprise%'"
        )
        assert old_names == []
    finally:
        await connection.close()


@pytest.mark.asyncio
async def test_check_constraints_accept_and_reject_expected_values(
    database_url: str,
) -> None:
    """Each check constraint accepts valid values and rejects values outside its rule."""
    database = await _initialized_database(database_url)
    try:
        for marker, status in enumerate(("pending", "approved", "consumed"), start=1):
            await database.pool.execute(
                "INSERT INTO device_codes("
                "code_hash, user_code_hash, device_name, status, created_at, expires_at)"
                " VALUES ($1, $2, $3, $4, $5, $6)",
                bytes([marker]),
                bytes([marker + 10]),
                "Test device",
                status,
                "2026-01-02T03:04:05.000Z",
                "2027-01-02T03:04:05.000Z",
            )
        with pytest.raises(asyncpg.CheckViolationError) as status_error:
            await database.pool.execute(
                "INSERT INTO device_codes("
                "code_hash, user_code_hash, device_name, status, created_at, expires_at)"
                " VALUES ($1, $2, $3, $4, $5, $6)",
                b"invalid-status",
                b"invalid-user-code",
                "Test device",
                "rejected",
                "2026-01-02T03:04:05.000Z",
                "2027-01-02T03:04:05.000Z",
            )
        assert status_error.value.constraint_name == "device_codes_status_check"

        for marker, provider in enumerate(("google", "github", "oidc"), start=20):
            await _insert_external_login_request(
                database,
                marker,
                provider=provider,
                nonce=None if marker == 20 else "n" * 43,
            )

        await _assert_external_login_request_rejected(
            database,
            "external_login_requests_state_hash_check",
            30,
            state_hash=b"s" * 31,
        )
        await _assert_external_login_request_rejected(
            database,
            "external_login_requests_state_hash_check",
            31,
            state_hash=b"s" * 33,
        )
        await _assert_external_login_request_rejected(
            database,
            "external_login_requests_browser_hash_check",
            32,
            browser_hash=b"b" * 31,
        )
        await _assert_external_login_request_rejected(
            database,
            "external_login_requests_browser_hash_check",
            33,
            browser_hash=b"b" * 33,
        )
        await _assert_external_login_request_rejected(
            database,
            "external_login_requests_provider_check",
            34,
            provider="saml",
        )
        await _assert_external_login_request_rejected(
            database,
            "external_login_requests_verifier_check",
            35,
            verifier="v" * 42,
        )
        await _assert_external_login_request_rejected(
            database,
            "external_login_requests_verifier_check",
            36,
            verifier="v" * 44,
        )
        await _assert_external_login_request_rejected(
            database,
            "external_login_requests_nonce_check",
            37,
            nonce="n" * 42,
        )
        await _assert_external_login_request_rejected(
            database,
            "external_login_requests_nonce_check",
            38,
            nonce="n" * 44,
        )
        await _insert_external_login_request(
            database,
            39,
            app_state="s" * 43,
            app_code_challenge="c" * 43,
        )
        await _assert_external_login_request_rejected(
            database,
            "external_login_requests_app_fields_check",
            40,
            app_state="s" * 43,
        )
        await _assert_external_login_request_rejected(
            database,
            "external_login_requests_app_fields_check",
            41,
            app_code_challenge="c" * 43,
        )
        await _assert_external_login_request_rejected(
            database,
            "external_login_requests_app_fields_check",
            42,
            app_state="+" * 43,
            app_code_challenge="c" * 43,
        )
        await _assert_external_login_request_rejected(
            database,
            "external_login_requests_app_fields_check",
            43,
            app_state="s" * 43,
            app_code_challenge="=" * 43,
        )

        await database.pool.execute(
            "INSERT INTO users(id, email, password_salt, password_hash, created_at)"
            " VALUES ('app-user', 'app@example.com', '\\x01', '\\x02',"
            " '2026-01-02T03:04:05.000Z')"
        )
        await database.pool.execute(
            "INSERT INTO app_login_codes(code_hash, user_id, code_challenge, expires_at)"
            " VALUES ($1, 'app-user', $2, '2027-01-02T03:04:05.000Z')",
            b"a" * 32,
            "c" * 43,
        )
        with pytest.raises(asyncpg.CheckViolationError) as code_hash_error:
            await database.pool.execute(
                "INSERT INTO app_login_codes(code_hash, user_id, code_challenge, expires_at)"
                " VALUES ($1, 'app-user', $2, '2027-01-02T03:04:05.000Z')",
                b"b" * 31,
                "d" * 43,
            )
        assert code_hash_error.value.constraint_name == "app_login_codes_code_hash_check"
        with pytest.raises(asyncpg.CheckViolationError) as challenge_error:
            await database.pool.execute(
                "INSERT INTO app_login_codes(code_hash, user_id, code_challenge, expires_at)"
                " VALUES ($1, 'app-user', $2, '2027-01-02T03:04:05.000Z')",
                b"b" * 32,
                "+" * 43,
            )
        assert challenge_error.value.constraint_name == "app_login_codes_code_challenge_check"
    finally:
        await database.close()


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
async def test_existing_business_table_without_meta_is_rejected(database_url: str) -> None:
    """A business table without the remaining schema cannot be treated as an empty database."""
    connection = await asyncpg.connect(database_url)
    try:
        await connection.execute("CREATE TABLE users(id text)")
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
async def test_same_named_view_in_complete_schema_is_rejected(database_url: str) -> None:
    """A view using a required table name is rejected when every other table is valid."""
    database = await _initialized_database(database_url)
    try:
        await database.pool.execute("DROP TABLE rate_limits")
        await database.pool.execute(
            "CREATE VIEW rate_limits AS"
            " SELECT 'scope'::text AS scope, '\\x00'::bytea AS subject_hash,"
            " '2000-01-01T00:00:00.000Z'::text AS window_started_at, 1 AS attempts"
        )
        with pytest.raises(DatabaseSchemaError, match="not ordinary tables: rate_limits"):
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
        "INSERT INTO devices("
        "id, user_id, token_hash, registration_key_hash, name, created_at)"
        " VALUES ($1, $2, $3, $4, $5, $6)",
        "device-1",
        "user-1",
        b"device",
        b"registration".ljust(32, b"-"),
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
