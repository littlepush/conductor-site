"""The SQLite storage foundation (design doc §5, §9).

A single aiosqlite pair of connections + WAL, mirroring podium's Database:
``connection`` serves every ordinary read and write in autocommit mode;
``txn_connection`` serves the explicit multi-statement transactions (approve
+ consume of a device code, device + service creation, rate-limit counting,
expired-row cleanup riding a write). Keeping the two apart means an ordinary
write can never land inside another operation's open BEGIN..COMMIT window.

The schema version is recorded in the meta table and only ever moves forward
(design doc §9: monotonic ``schema_version``, the whole startup schema step
inside one transaction, a newer database refuses to start on an older
program). Version 1 is the initial shape and version 2 adds external sign-in
identities and one-time login requests. Every init_schema run — creation,
migration statements, the idempotent full-schema top-up and the version
write — executes inside exactly one BEGIN IMMEDIATE..COMMIT, so a mid-way
failure or process interruption rolls back completely and the next startup
can migrate again. Future versions register their statements in
``_MIGRATIONS``; each entry upgrades the previous version to its key, and
every intermediate version must be registered (an empty tuple when its
changes are pure additions) — a claimed-but-unregistered version stops the
startup before anything is written.
A startup that actually upgrades (the recorded version sits below the
program's) first writes a consistent single-file backup of the database
(``backup_database``), kept as the rollback point for ``restore_database_backup``
when the post-upgrade checks fail.

Usage examples:
    db = Database(path)
    await db.connect()
    await db.init_schema()   # creates v2 or migrates forward, refuses newer
    ...
    await db.close()
"""

from __future__ import annotations

import os
import shutil
import sqlite3
from pathlib import Path

import aiosqlite

SCHEMA_VERSION = 2

# The pre-upgrade backup file sits next to the database: <db>.pre-upgrade.
PRE_UPGRADE_BACKUP_SUFFIX = ".pre-upgrade"

# During a restore the backup is staged under this suffix first and then
# swapped onto the database file with one atomic rename.
RESTORE_STAGING_SUFFIX = ".restore-staging"

_BASE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    password_salt BLOB NOT NULL,
    password_hash BLOB NOT NULL,
    created_at    TEXT NOT NULL
);

-- Browser sessions (design doc §5: 7-day fixed expiry, digest primary key,
-- validity is decided by expires_at at authentication time, never extended).
CREATE TABLE IF NOT EXISTS web_sessions (
    id_hash    BLOB PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_web_sessions_user ON web_sessions(user_id);

-- iOS app tokens (design doc §5: 30-day fixed expiry, digest primary key).
CREATE TABLE IF NOT EXISTS app_tokens (
    token_hash BLOB PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_app_tokens_user ON app_tokens(user_id);

-- Podium browser authorization requests (design doc §5: 5-minute expiry;
-- pending -> approved at user confirmation; consumed once polled, and the
-- row is deleted in the same transaction that creates the device/service).
CREATE TABLE IF NOT EXISTS device_codes (
    code_hash      BLOB PRIMARY KEY,
    user_code_hash BLOB NOT NULL UNIQUE,
    device_name    TEXT NOT NULL,
    status         TEXT NOT NULL CHECK(status IN ('pending','approved','consumed')),
    user_id        TEXT REFERENCES users(id),
    created_at     TEXT NOT NULL,
    expires_at     TEXT NOT NULL
);

-- Podium identities (design doc §5: one device token per device; deleting a
-- device cascades to its service row and closes the live connection).
CREATE TABLE IF NOT EXISTS devices (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash BLOB NOT NULL UNIQUE,
    name       TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_devices_user ON devices(user_id);

-- One podium per device (design doc §5: online status lives in the live
-- connection, never as a stored boolean; last_seen_at is the connect layer's record).
CREATE TABLE IF NOT EXISTS services (
    id           TEXT PRIMARY KEY,
    device_id    TEXT NOT NULL UNIQUE REFERENCES devices(id) ON DELETE CASCADE,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    last_seen_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_services_user ON services(user_id, name, id);

-- Fixed-window request counters (design doc §5/§6: subject_hash =
-- SHA-256(scope + ':' + normalized subject); one row per subject holding the
-- current window; earlier-window rows are deleted in the same transaction).
CREATE TABLE IF NOT EXISTS rate_limits (
    scope             TEXT NOT NULL,
    subject_hash      BLOB NOT NULL,
    window_started_at TEXT NOT NULL,
    attempts          INTEGER NOT NULL,
    PRIMARY KEY(scope, subject_hash)
);
"""


_EXTERNAL_AUTH_SCHEMA_SQL = """
-- An external subject belongs to one local account. BINARY comparison keeps
-- issuer and subject identifiers byte-for-byte case-sensitive.
CREATE TABLE IF NOT EXISTS external_identities (
    issuer     TEXT NOT NULL COLLATE BINARY,
    subject    TEXT NOT NULL COLLATE BINARY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    PRIMARY KEY(issuer, subject)
);
CREATE INDEX IF NOT EXISTS idx_external_identities_user
    ON external_identities(user_id);

-- Short-lived authorization requests. Only digests of the state and browser
-- binding values are stored; nonce is absent for GitHub OAuth.
CREATE TABLE IF NOT EXISTS external_login_requests (
    state_hash   BLOB NOT NULL PRIMARY KEY CHECK(length(state_hash) = 32),
    browser_hash BLOB NOT NULL CHECK(length(browser_hash) = 32),
    provider     TEXT NOT NULL CHECK(provider IN ('google','github','oidc')),
    issuer       TEXT NOT NULL,
    client_id    TEXT NOT NULL,
    verifier     TEXT NOT NULL CHECK(length(verifier) = 43),
    nonce        TEXT CHECK(nonce IS NULL OR length(nonce) = 43),
    next_path    TEXT NOT NULL,
    expires_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_external_login_requests_expires
    ON external_login_requests(expires_at);
"""

_SCHEMA_SQL = _BASE_SCHEMA_SQL + _EXTERNAL_AUTH_SCHEMA_SQL


def _split_sql_statements(script: str) -> list[str]:
    """Split one SQL script into executable statements (execute() runs them inside a transaction).

    executescript cannot be used inside BEGIN..COMMIT: it implicitly commits
    first and auto-commits statement by statement, which is exactly what the
    single-transaction rule of design doc §9 forbids. The schema scripts in
    this module carry standalone ``--`` comment lines (some containing
    semicolons), so comment lines are dropped before the split; the scripts
    use no string literals containing ``;`` and no trailing comments, which
    keeps the plain split exact. Blank remains of separators are dropped.
    """
    lines = [line for line in script.splitlines() if not line.strip().startswith("--")]
    return [statement.strip() for statement in "\n".join(lines).split(";") if statement.strip()]


# Each entry upgrades the preceding schema version to its key. Fresh files
# and migrated files share the same external authentication definitions.
_MIGRATIONS: dict[int, tuple[str, ...]] = {
    2: tuple(_split_sql_statements(_EXTERNAL_AUTH_SCHEMA_SQL)),
}


class SchemaTooNewError(RuntimeError):
    """The database file was written by a newer program and cannot be opened here (design doc §9)."""


def pre_upgrade_backup_path(db_path: Path) -> Path:
    """Where the pre-upgrade backup of this database file lives (design doc §9)."""
    return db_path.with_name(db_path.name + PRE_UPGRADE_BACKUP_SUFFIX)


async def backup_database(db_path: Path, backup_path: Path) -> None:
    """Write a consistent single-file copy of the database (design doc §9).

    Uses the SQLite online backup API, which reads the database through the
    WAL: the copy holds every committed transaction even when -wal sidecar
    files still hold them. A previous backup file is replaced first, so the
    file always holds the state right before the most recent upgrade attempt.
    """
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    if backup_path.exists():
        backup_path.unlink()
    target = sqlite3.connect(backup_path)
    try:
        async with aiosqlite.connect(db_path) as source:
            await source.backup(target)
    finally:
        target.close()


def restore_database_backup(db_path: Path, backup_path: Path) -> None:
    """Replace the live database files with the pre-upgrade backup (design doc §9).

    Called after the post-upgrade verification failed and the new process
    stopped: the previous program version cannot read a newer schema, so the
    file must go back to its pre-upgrade state for it to run again.

    The procedure never damages the database it is replacing, however far it
    gets interrupted:
    - the backup is copied to a staging file next to the database and swapped
      in with one atomic rename, so the live files end up either untouched or
      fully replaced, never half-written;
    - before the swap, the database being discarded is checkpointed: its WAL
      content merges into the main file and the WAL shrinks to zero bytes.
      An interruption after that point loses nothing (the main file alone is
      complete), and the zero-length WAL left behind can never replay old
      pages into the restored file.
    A failing checkpoint aborts the restore with the live files untouched.
    """
    if not backup_path.is_file():
        raise FileNotFoundError(
            f"the pre-upgrade backup {backup_path} is missing; the database cannot be restored"
        )
    staging = db_path.with_name(db_path.name + RESTORE_STAGING_SUFFIX)
    shutil.copyfile(backup_path, staging)
    _checkpoint_discarded_database(db_path)
    os.replace(staging, db_path)
    # The sidecars of the discarded database: after the checkpoint they hold
    # nothing, and removing them keeps the restored file's first open clean.
    for suffix in ("-wal", "-shm"):
        candidate = Path(str(db_path) + suffix)
        if candidate.exists():
            candidate.unlink()


def _checkpoint_discarded_database(db_path: Path) -> None:
    """Merge the WAL of the database being discarded into its main file.

    ``wal_checkpoint(TRUNCATE)`` folds every committed frame into the main
    file and truncates the WAL to zero bytes, so the main file alone is a
    complete database: an interruption before the swap cannot lose committed
    transactions, and a WAL surviving the swap carries no pages that could
    replay into the restored file. A checkpoint that cannot finish aborts
    the caller before anything is replaced.
    """
    if not Path(str(db_path) + "-wal").exists():
        return
    connection = sqlite3.connect(db_path)
    try:
        row = connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    finally:
        connection.close()
    if row is not None and row[0] != 0:
        raise RuntimeError(
            f"the database at {db_path} could not be checkpointed; the restore was aborted"
        )


class Database:
    """A thin wrapper over the aiosqlite connections: connect -> init_schema -> use -> close.

    Two connections share one file: ``connection`` for ordinary reads and
    writes, ``txn_connection`` for the store's atomic write groups. Both run
    WAL with synchronous=NORMAL and enforce the declared foreign keys, so a
    deleted user or device really removes its sessions, tokens and services.
    """

    def __init__(self, path: Path) -> None:
        self._path = path
        self._conn: aiosqlite.Connection | None = None
        self._txn_conn: aiosqlite.Connection | None = None

    @property
    def connection(self) -> aiosqlite.Connection:
        """The ordinary connection (autocommit; raises RuntimeError before connect())."""
        if self._conn is None:
            raise RuntimeError("the database is not connected yet (call connect() first)")
        return self._conn

    @property
    def txn_connection(self) -> aiosqlite.Connection:
        """The dedicated transaction connection (atomic write groups; raises RuntimeError before connect())."""
        if self._txn_conn is None:
            raise RuntimeError("the database is not connected yet (call connect() first)")
        return self._txn_conn

    async def connect(self) -> None:
        """Open both connections (WAL; foreign keys enforced per connection, podium's proven setup)."""
        self._conn = await aiosqlite.connect(self._path, isolation_level=None)
        await self._conn.execute("PRAGMA journal_mode = WAL")
        # synchronous=NORMAL is the recommended WAL pairing: commits append to
        # the WAL without a per-commit fsync; a power cut can lose at most the
        # last small stretch of commits, which account/session rows tolerate.
        await self._conn.execute("PRAGMA synchronous = NORMAL")
        await self._conn.execute("PRAGMA foreign_keys = ON")
        await self._conn.execute("PRAGMA busy_timeout = 5000")
        self._txn_conn = await aiosqlite.connect(self._path, isolation_level=None)
        await self._txn_conn.execute("PRAGMA synchronous = NORMAL")
        await self._txn_conn.execute("PRAGMA foreign_keys = ON")
        await self._txn_conn.execute("PRAGMA busy_timeout = 5000")
        # Row access by column name keeps the store readable as the tables grow.
        self._conn.row_factory = aiosqlite.Row
        self._txn_conn.row_factory = aiosqlite.Row

    async def init_schema(self) -> int | None:
        """Create v2 on a fresh file, run pending migrations forward, refuse a newer file (design doc §9).

        Returns the schema version found before the run (None on a fresh file).
        An upgrade (that version sits below this program's) backs the file up
        first, so a failed post-upgrade verification can put it back.

        Everything — the backup, schema statements, migration statements and
        the ``schema_version`` write — happens before or inside exactly one
        BEGIN IMMEDIATE..COMMIT: a statement failure or a process interruption
        rolls back completely, the database stays at its old version and the
        next startup can migrate again.
        """
        version = await self._read_version()
        if version is not None and version > SCHEMA_VERSION:
            raise SchemaTooNewError(
                f"database schema version {version} is newer than the supported"
                f" version {SCHEMA_VERSION}; upgrade this program first"
            )
        statements: list[str] = []
        if version is None:
            # Fresh database: the complete shape (all IF NOT EXISTS, harmless
            # when a half-created file from an interrupted run shows up again
            # — that run's transaction rolled back, so this is just defensive).
            statements.extend(_split_sql_statements(_SCHEMA_SQL))
        else:
            # Version steps first, in order; each entry upgrades the previous
            # version to its key (design doc §9). Every intermediate version
            # must be registered: a missing entry stops the startup before
            # anything is written, so an unmigrated database can never be
            # marked as upgraded. A version whose changes are pure additions
            # registers an empty statement tuple.
            for target in range(version + 1, SCHEMA_VERSION + 1):
                if target not in _MIGRATIONS:
                    raise RuntimeError(
                        f"schema version {target} has no registered migration"
                        " statements; register them in _MIGRATIONS before"
                        " claiming this version"
                    )
                statements.extend(_MIGRATIONS[target])
            # Idempotent top-up with the full schema: harmless on an
            # up-to-date database, and it materializes pure-addition steps.
            statements.extend(_split_sql_statements(_SCHEMA_SQL))
        if version is not None and version > 0 and version < SCHEMA_VERSION:
            # Upgrade run: capture the pre-upgrade state before anything
            # changes, so the old program version can be brought back after a
            # failure. This sits after the registration check above on
            # purpose: a program bug stops the startup without writing a file.
            await backup_database(self._path, pre_upgrade_backup_path(self._path))
        conn = self.connection
        await conn.execute("BEGIN IMMEDIATE")
        try:
            for statement in statements:
                await conn.execute(statement)
            await conn.execute(
                "INSERT INTO meta(key, value) VALUES ('schema_version', ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (str(SCHEMA_VERSION),),
            )
        except BaseException:
            await conn.execute("ROLLBACK")
            raise
        await conn.execute("COMMIT")
        return version

    async def _read_version(self) -> int | None:
        """Read the schema_version in the meta table (None when nothing is recorded yet)."""
        conn = self.connection
        async with conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'meta'"
        ) as cursor:
            if await cursor.fetchone() is None:
                return None
        async with conn.execute("SELECT value FROM meta WHERE key = 'schema_version'") as cursor:
            row = await cursor.fetchone()
        return int(row[0]) if row is not None else None

    async def close(self) -> None:
        """Close both connections (idempotent; an unclosed worker thread keeps the process alive)."""
        if self._conn is not None:
            await self._conn.close()
            self._conn = None
        if self._txn_conn is not None:
            await self._txn_conn.close()
            self._txn_conn = None


async def read_schema_version(path: Path) -> int | None:
    """Read the schema_version in a database file (None when not recorded; for tests and checks)."""
    async with (
        aiosqlite.connect(path) as conn,
        conn.execute("SELECT value FROM meta WHERE key = 'schema_version'") as cursor,
    ):
        row = await cursor.fetchone()
    if row is None:
        return None
    return int(row[0])
