"""PostgreSQL connection pool and schema initialization.

The service uses one asyncpg pool per process. Startup takes a PostgreSQL
transaction advisory lock before it examines the public schema, so concurrent
processes either create the complete schema once or observe the committed
result. This service uses schema version 6 and intentionally has no
SQLite migration, backup, or restore path.

Usage example:
    database = Database(database_url)
    await database.connect()
    await database.init_schema()
    ...
    await database.close()
"""

from __future__ import annotations

from importlib import resources
from pathlib import Path

import asyncpg

SCHEMA_VERSION = "6"
SCHEMA_LOCK_KEY = 842001
_ENTERPRISE_SCHEMA_RESOURCE = "enterprise_foundation.sql"
_TEAM_CONVERSION_RESOURCE = "team_conversion.sql"
_RUNTIME_CONFIG_SCHEMA_RESOURCE = "runtime_image_config.sql"

TABLE_NAMES = frozenset(
    {
        "meta",
        "users",
        "web_sessions",
        "app_tokens",
        "device_codes",
        "devices",
        "services",
        "rate_limits",
        "external_identities",
        "external_login_requests",
        "app_login_codes",
        "client_tokens",
        "teams",
        "team_memberships",
        "team_iam_accounts",
        "team_iam_credentials",
        "team_llm_endpoints",
        "team_image_uploads",
        "team_images",
        "team_volumes",
        "team_runtime_clusters",
        "team_runtime_instances",
        "team_agent_sessions",
        "team_agent_tasks",
        "team_request_keys",
        "team_task_answers",
        "team_scale_operations",
        "site_config",
        "site_admin_tokens",
        "team_upgrade_operations",
    }
)


def _load_change_schema(resource: str, change_name: str, marker: str) -> str:
    """Load one release change script and keep only its schema statements."""
    try:
        migration = (
            resources.files("conductor_service").joinpath(resource).read_text(encoding="utf-8")
        )
    except FileNotFoundError:
        migration_path = Path(__file__).resolve().parents[2] / "database" / "changes" / change_name
        migration = migration_path.read_text(encoding="utf-8")
    schema, found, _remainder = migration.partition(marker)
    if not found:
        raise RuntimeError(f"{change_name} has no version update marker")
    return schema


def _load_enterprise_schema() -> str:
    """Load the released version-4 schema shared with the release migration."""
    return _load_change_schema(
        _ENTERPRISE_SCHEMA_RESOURCE,
        "20261208_0004_enterprise_foundation.sql",
        "UPDATE meta SET value = '4' WHERE key = 'schema_version' AND value = '3';",
    )


def _load_team_conversion() -> str:
    """Load the script that changes the version-4 schema to Team names."""
    return _load_change_schema(
        _TEAM_CONVERSION_RESOURCE,
        "20261209_0004_team_conversion.sql",
        "INSERT INTO schema_migrations(name) VALUES ('20261209_0004_team_conversion.sql');",
    )


def _load_runtime_image_config_schema() -> str:
    """Load the version-5 schema shared with the release migration."""
    return _load_change_schema(
        _RUNTIME_CONFIG_SCHEMA_RESOURCE,
        "20261210_0005_runtime_image_config.sql",
        "UPDATE meta SET value = '5' WHERE key = 'schema_version' AND value = '4';",
    )


_SCHEMA_STATEMENTS = (
    """
    CREATE TABLE meta (
        key   TEXT COLLATE "C" PRIMARY KEY,
        value TEXT COLLATE "C" NOT NULL
    )
    """,
    """
    CREATE TABLE users (
        id            TEXT COLLATE "C" PRIMARY KEY,
        email         TEXT COLLATE "C" NOT NULL UNIQUE,
        password_salt BYTEA NOT NULL,
        password_hash BYTEA NOT NULL,
        created_at    TEXT COLLATE "C" NOT NULL
    )
    """,
    """
    CREATE TABLE web_sessions (
        id_hash    BYTEA PRIMARY KEY,
        user_id    TEXT COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at TEXT COLLATE "C" NOT NULL,
        expires_at TEXT COLLATE "C" NOT NULL
    )
    """,
    "CREATE INDEX idx_web_sessions_user ON web_sessions(user_id)",
    """
    CREATE TABLE app_tokens (
        token_hash BYTEA PRIMARY KEY,
        user_id    TEXT COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at TEXT COLLATE "C" NOT NULL,
        expires_at TEXT COLLATE "C" NOT NULL
    )
    """,
    "CREATE INDEX idx_app_tokens_user ON app_tokens(user_id)",
    """
    CREATE TABLE device_codes (
        code_hash      BYTEA PRIMARY KEY,
        user_code_hash BYTEA NOT NULL UNIQUE,
        device_name    TEXT COLLATE "C" NOT NULL,
        status         TEXT COLLATE "C" NOT NULL
            CHECK(status IN ('pending', 'approved', 'consumed')),
        user_id        TEXT COLLATE "C" REFERENCES users(id),
        created_at     TEXT COLLATE "C" NOT NULL,
        expires_at     TEXT COLLATE "C" NOT NULL
    )
    """,
    """
    CREATE TABLE devices (
        id                    TEXT COLLATE "C" PRIMARY KEY,
        user_id               TEXT COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash            BYTEA NOT NULL UNIQUE,
        registration_key_hash BYTEA NOT NULL UNIQUE CHECK(length(registration_key_hash) = 32),
        name                  TEXT COLLATE "C" NOT NULL,
        created_at            TEXT COLLATE "C" NOT NULL
    )
    """,
    "CREATE INDEX idx_devices_user ON devices(user_id)",
    """
    CREATE TABLE services (
        id           TEXT COLLATE "C" PRIMARY KEY,
        device_id    TEXT COLLATE "C" NOT NULL UNIQUE
            REFERENCES devices(id) ON DELETE CASCADE,
        user_id      TEXT COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name         TEXT COLLATE "C" NOT NULL,
        created_at   TEXT COLLATE "C" NOT NULL,
        last_seen_at TEXT COLLATE "C"
    )
    """,
    "CREATE INDEX idx_services_user ON services(user_id, name, id)",
    """
    CREATE TABLE client_tokens (
        token_hash BYTEA PRIMARY KEY CHECK(length(token_hash) = 32),
        pat_hash   BYTEA NOT NULL REFERENCES app_tokens(token_hash) ON DELETE CASCADE,
        service_id TEXT COLLATE "C" NOT NULL REFERENCES services(id) ON DELETE CASCADE,
        expires_at TEXT COLLATE "C" NOT NULL
    )
    """,
    "CREATE INDEX idx_client_tokens_pat ON client_tokens(pat_hash)",
    "CREATE INDEX idx_client_tokens_service ON client_tokens(service_id)",
    "CREATE INDEX idx_client_tokens_expires ON client_tokens(expires_at)",
    """
    CREATE TABLE rate_limits (
        scope             TEXT COLLATE "C" NOT NULL,
        subject_hash      BYTEA NOT NULL,
        window_started_at TEXT COLLATE "C" NOT NULL,
        attempts          INTEGER NOT NULL,
        PRIMARY KEY(scope, subject_hash)
    )
    """,
    """
    CREATE TABLE external_identities (
        issuer     TEXT COLLATE "C" NOT NULL,
        subject    TEXT COLLATE "C" NOT NULL,
        user_id    TEXT COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at TEXT COLLATE "C" NOT NULL,
        PRIMARY KEY(issuer, subject)
    )
    """,
    "CREATE INDEX idx_external_identities_user ON external_identities(user_id)",
    """
    CREATE TABLE external_login_requests (
        state_hash         BYTEA NOT NULL PRIMARY KEY CHECK(length(state_hash) = 32),
        browser_hash       BYTEA NOT NULL CHECK(length(browser_hash) = 32),
        provider           TEXT COLLATE "C" NOT NULL
            CHECK(provider IN ('google', 'github', 'oidc')),
        issuer             TEXT COLLATE "C" NOT NULL,
        client_id          TEXT COLLATE "C" NOT NULL,
        verifier           TEXT COLLATE "C" NOT NULL CHECK(length(verifier) = 43),
        nonce              TEXT COLLATE "C" CHECK(nonce IS NULL OR length(nonce) = 43),
        next_path          TEXT COLLATE "C" NOT NULL,
        app_state          TEXT COLLATE "C",
        app_code_challenge TEXT COLLATE "C",
        expires_at         TEXT COLLATE "C" NOT NULL,
        CONSTRAINT external_login_requests_app_fields_check CHECK(
            (app_state IS NULL AND app_code_challenge IS NULL)
            OR (
                app_state IS NOT NULL
                AND app_code_challenge IS NOT NULL
                AND app_state ~ '^[A-Za-z0-9_-]{43}$'
                AND app_code_challenge ~ '^[A-Za-z0-9_-]{43}$'
            )
        )
    )
    """,
    "CREATE INDEX idx_external_login_requests_expires ON external_login_requests(expires_at)",
    """
    CREATE TABLE app_login_codes (
        code_hash      BYTEA PRIMARY KEY CHECK(length(code_hash) = 32),
        user_id        TEXT COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        code_challenge TEXT COLLATE "C" NOT NULL
            CHECK(code_challenge ~ '^[A-Za-z0-9_-]{43}$'),
        expires_at     TEXT COLLATE "C" NOT NULL
    )
    """,
    "CREATE INDEX idx_app_login_codes_expires ON app_login_codes(expires_at)",
    _load_enterprise_schema(),
    _load_team_conversion(),
    _load_runtime_image_config_schema(),
    "INSERT INTO meta(key, value) VALUES ('schema_version', '6')",
)


class DatabaseSchemaError(RuntimeError):
    """The public schema is not empty and does not match schema version 6."""


async def _setup_connection(connection: asyncpg.Connection) -> None:
    """Keep every borrowed connection in the database's public schema."""
    await connection.execute("SET search_path TO public")


class Database:
    """Own the process-wide asyncpg pool and initialize the public schema."""

    def __init__(self, database_url: str) -> None:
        self._database_url = database_url
        self._pool: asyncpg.Pool | None = None

    @property
    def pool(self) -> asyncpg.Pool:
        """Return the connected pool or raise before ``connect`` completes."""
        if self._pool is None:
            raise RuntimeError("the database is not connected yet (call connect() first)")
        return self._pool

    async def connect(self) -> None:
        """Create the process pool with one initial and at most ten connections."""
        if self._pool is not None:
            return
        self._pool = await asyncpg.create_pool(
            dsn=self._database_url,
            min_size=1,
            max_size=10,
            setup=_setup_connection,
        )

    async def init_schema(self) -> None:
        """Create schema version 6 in an empty public schema or verify an existing one.

        Any object using one of the expected table names makes this an existing
        schema. Existing schemas must contain every name as ordinary tables
        and must record version 6. The advisory lock and all checks or creates
        share one READ COMMITTED transaction.
        """
        async with (
            self.pool.acquire() as connection,
            connection.transaction(isolation="read_committed"),
        ):
            await connection.execute("SET LOCAL search_path TO public")
            await connection.execute("SELECT pg_advisory_xact_lock($1::bigint)", SCHEMA_LOCK_KEY)
            rows = await connection.fetch(
                """
                    SELECT c.relname, c.relkind::text AS relkind
                    FROM pg_catalog.pg_class AS c
                    JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'public'
                      AND c.relname = ANY($1::text[])
                    """,
                sorted(TABLE_NAMES),
            )
            if not rows:
                for statement in _SCHEMA_STATEMENTS:
                    await connection.execute(statement)
                return

            objects = {row["relname"]: row["relkind"] for row in rows}
            missing = sorted(TABLE_NAMES - objects.keys())
            wrong_kind = sorted(name for name, kind in objects.items() if kind != "r")
            if missing or wrong_kind:
                details: list[str] = []
                if missing:
                    details.append(f"missing tables: {', '.join(missing)}")
                if wrong_kind:
                    details.append(f"names that are not ordinary tables: {', '.join(wrong_kind)}")
                raise DatabaseSchemaError(
                    "the PostgreSQL public schema is incomplete (" + "; ".join(details) + ")"
                )

            version = await connection.fetchval(
                "SELECT value FROM meta WHERE key = 'schema_version'"
            )
            if version is None:
                raise DatabaseSchemaError(
                    "the PostgreSQL public schema has no schema_version record"
                )
            if version != SCHEMA_VERSION:
                raise DatabaseSchemaError(
                    f"PostgreSQL schema version {version} is not supported; expected"
                    f" version {SCHEMA_VERSION}"
                )

    async def close(self) -> None:
        """Close the connection pool; repeated calls are safe."""
        if self._pool is None:
            return
        await self._pool.close()
        self._pool = None
