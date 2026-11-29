"""PostgreSQL connection pool and schema verification.

The service uses one asyncpg pool per process. The schema itself is applied
by the release db-migrate job, which runs the DDL scripts from the
repository's database/ directory before the service is deployed. The service
never creates schema objects: startup only verifies that the ten service
tables exist as ordinary tables and record schema version 1. There is no
SQLite migration, backup, or restore path.

Usage example:
    database = Database(database_url)
    await database.connect()
    await database.verify_schema()
    ...
    await database.close()
"""

from __future__ import annotations

import asyncpg

SCHEMA_VERSION = "1"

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
    }
)


class DatabaseSchemaError(RuntimeError):
    """The public schema does not contain the verified schema version 1."""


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

    async def verify_schema(self) -> None:
        """Verify the public schema contains all ten tables at version 1.

        The schema is created by the release db-migrate job from the DDL
        scripts in the repository's database/ directory; the service refuses
        to start on an empty or mismatched schema instead of creating one.
        """
        async with self.pool.acquire() as connection:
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
                raise DatabaseSchemaError(
                    "the PostgreSQL public schema is empty; apply the database/"
                    " change scripts with the release db-migrate job before"
                    " starting the service"
                )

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
