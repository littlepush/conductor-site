"""The release change scripts, applied with the rules of the release database job."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import uuid
from pathlib import Path

import asyncpg
import pytest

from conductor_service.db import Database

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
CHANGES = REPOSITORY_ROOT / "database" / "changes"
STORED_RELEASES = REPOSITORY_ROOT / "tests" / "data"
# The change scripts of the last deployed release, stored unchanged under
# tests/data/<tag>. They come from the site_v0.0.13 tag at commit
# 2be9a55809cd912db7b60d89b7f8f62320922640.
LAST_DEPLOYED_RELEASE = "site_v0.0.13"
LAST_DEPLOYED_CHANGES = STORED_RELEASES / LAST_DEPLOYED_RELEASE
# The scripts that a release applies to the last deployed release.
PENDING_SCRIPTS = [
    "20261209_0004_team_conversion.sql",
    "20261210_0005_runtime_image_config.sql",
    "20261210_0006_team_memberships.sql",
]
RELEASE_TAG_GLOB = "site_v*"

_STRUCTURE_QUERIES = (
    """
    SELECT 'table ' || c.relname || ' ' || a.attname || ' ' || format_type(a.atttypid, a.atttypmod)
           || ' nullable=' || (NOT a.attnotnull)::text
           || ' default=' || coalesce(pg_get_expr(d.adbin, d.adrelid), '-')
           || ' collation=' || coalesce(coll.collname, '-')
      FROM pg_catalog.pg_class AS c
      JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
      JOIN pg_catalog.pg_attribute AS a
        ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
      LEFT JOIN pg_catalog.pg_attrdef AS d ON d.adrelid = c.oid AND d.adnum = a.attnum
      LEFT JOIN pg_catalog.pg_collation AS coll ON coll.oid = a.attcollation
     WHERE n.nspname = 'public' AND c.relkind = 'r'
     ORDER BY c.relname, a.attnum
    """,
    """
    SELECT 'constraint ' || rel.relname || ' ' || con.conname || ' ' || con.contype::text || ' '
           || pg_get_constraintdef(con.oid)
      FROM pg_catalog.pg_constraint AS con
      JOIN pg_catalog.pg_class AS rel ON rel.oid = con.conrelid
     WHERE con.connamespace = 'public'::regnamespace
     ORDER BY rel.relname, con.conname
    """,
    """
    SELECT 'index ' || tbl.relname || ' ' || idx.relname || ' ' || pg_get_indexdef(x.indexrelid)
      FROM pg_catalog.pg_index AS x
      JOIN pg_catalog.pg_class AS idx ON idx.oid = x.indexrelid
      JOIN pg_catalog.pg_class AS tbl ON tbl.oid = x.indrelid
     WHERE tbl.relnamespace = 'public'::regnamespace
     ORDER BY tbl.relname, idx.relname
    """,
    """
    SELECT 'trigger ' || tbl.relname || ' ' || trg.tgname || ' ' || pg_get_triggerdef(trg.oid)
      FROM pg_catalog.pg_trigger AS trg
      JOIN pg_catalog.pg_class AS tbl ON tbl.oid = trg.tgrelid
     WHERE tbl.relnamespace = 'public'::regnamespace AND NOT trg.tgisinternal
     ORDER BY tbl.relname, trg.tgname
    """,
    """
    SELECT 'function ' || pg_get_functiondef(p.oid)
      FROM pg_catalog.pg_proc AS p
     WHERE p.pronamespace = 'public'::regnamespace
     ORDER BY p.proname, pg_get_function_identity_arguments(p.oid)
    """,
    """
    SELECT 'sequence ' || sequencename || ' ' || data_type::text || ' ' || start_value || ' '
           || increment_by || ' ' || min_value || ' ' || max_value || ' ' || cache_size || ' '
           || cycle
      FROM pg_catalog.pg_sequences
     WHERE schemaname = 'public'
     ORDER BY sequencename
    """,
)


async def _apply_like_the_release_job(connection: asyncpg.Connection, directory: Path) -> list[str]:
    """Apply the scripts of one directory with the rules of deploy/db-migrate/job.yaml.

    The job visits the scripts in file name order, skips a script whose file
    name is recorded in schema_migrations, and applies every other script in
    one transaction. Its lookup before the first script fails and is ignored.
    """
    applied: list[str] = []
    for script in sorted(directory.glob("*.sql")):
        try:
            recorded = await connection.fetchval(
                "SELECT 1 FROM schema_migrations WHERE name = $1", script.name
            )
        except asyncpg.UndefinedTableError:
            recorded = None
        if recorded:
            continue
        async with connection.transaction():
            await connection.execute(script.read_text(encoding="utf-8"))
        applied.append(script.name)
    return applied


async def _structure(database: asyncpg.Connection | asyncpg.Pool) -> list[str]:
    """Describe every object of the public schema by its stored definition."""
    described: list[str] = []
    for query in _STRUCTURE_QUERIES:
        described.extend(row[0] for row in await database.fetch(query))
    return described


def _without_applied_list(described: list[str]) -> list[str]:
    """Drop the applied list of the release job, which the service does not create."""
    return [
        entry
        for entry in described
        if not entry.startswith("table schema_migrations ") and " schema_migrations_" not in entry
    ]


async def _reset_public_schema(database_url: str) -> None:
    """Leave an empty public schema, as for a new installation."""
    admin = await asyncpg.connect(database_url)
    try:
        await admin.execute("DROP SCHEMA public CASCADE")
        await admin.execute("CREATE SCHEMA public")
    finally:
        await admin.close()


async def _insert_image(
    connection: asyncpg.Connection, team_id: str | None, base_image_id: str | None, name: str
) -> str:
    """Insert one runtime image and let validate_team_image check it."""
    image_id = str(uuid.uuid4())
    await connection.execute(
        "INSERT INTO team_images(id, team_id, base_image_id, name, reference, architecture,"
        " runtime_contract_version, podium_version, baton_version, provider_versions, enabled,"
        " created_at)"
        " VALUES ($1, $2, $3, $4, $5, 'arm64', 1, '0.9.10', '0.9.10', '{}'::jsonb, true,"
        " CURRENT_TIMESTAMP)",
        image_id,
        team_id,
        base_image_id,
        name,
        f"reference-{image_id}",
    )
    return image_id


def _git(*arguments: str, redact: str = "") -> str:
    """Run one git command of this repository without waiting for a credential prompt."""
    environment = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_SSH_COMMAND": "ssh -o BatchMode=yes",
    }
    result = subprocess.run(
        ["git", *arguments],
        cwd=REPOSITORY_ROOT,
        capture_output=True,
        text=True,
        check=False,
        env=environment,
        timeout=120,
    )
    if result.returncode != 0:
        # The origin address of a pipeline carries the job token and is never printed.
        message = (result.stderr or result.stdout or "git failed").strip()
        raise RuntimeError(message.replace(redact, "<origin>") if redact else message)
    return result.stdout


def _blob_id(path: Path) -> str:
    """Return the git blob id of one file of the working tree."""
    content = path.read_bytes()
    return hashlib.sha1(f"blob {len(content)}\0".encode() + content).hexdigest()


def _released_change_scripts(directory: Path) -> dict[str, dict[str, str]]:
    """Return the blob id of every change script of every release tag."""
    if shutil.which("git") is None:
        pytest.skip("git is required to read the release tags")
    remote = _git("remote", "get-url", "origin").strip()
    listing = _git(
        "ls-remote",
        "--tags",
        "--refs",
        "origin",
        f"refs/tags/{RELEASE_TAG_GLOB}",
        redact=remote,
    )
    tags = [line.split("\t")[1].rsplit("/", 1)[1] for line in listing.splitlines()]
    if not tags:
        pytest.skip("the origin has no release tag")
    releases = directory / "releases.git"
    _git("init", "--quiet", "--bare", str(releases))
    _git(
        "-C",
        str(releases),
        "fetch",
        "--quiet",
        "--depth=1",
        remote,
        f"+refs/tags/{RELEASE_TAG_GLOB}:refs/tags/{RELEASE_TAG_GLOB}",
        redact=remote,
    )
    scripts: dict[str, dict[str, str]] = {}
    for tag in tags:
        scripts[tag] = {}
        tree = _git("-C", str(releases), "ls-tree", "-r", tag, "--", "database/changes")
        for line in tree.splitlines():
            _mode, kind, blob_id, path = line.split(maxsplit=3)
            if kind == "blob" and path.endswith(".sql"):
                scripts[tag][Path(path).name] = blob_id
    return scripts


@pytest.mark.asyncio
async def test_upgrade_from_the_last_deployed_release_reaches_the_fresh_schema(
    database_url: str,
) -> None:
    """The pending scripts take the last deployed release to the schema of a new install."""
    connection = await asyncpg.connect(database_url)
    try:
        await _apply_like_the_release_job(connection, LAST_DEPLOYED_CHANGES)
        version = await connection.fetchval("SELECT value FROM meta WHERE key = 'schema_version'")
        assert version == "4"

        assert await _apply_like_the_release_job(connection, CHANGES) == PENDING_SCRIPTS
        assert await _apply_like_the_release_job(connection, CHANGES) == []
        upgraded = await _structure(connection)
    finally:
        await connection.close()

    database = Database(database_url)
    await database.connect()
    try:
        await database.init_schema()
        version = await database.pool.fetchval(
            "SELECT value FROM meta WHERE key = 'schema_version'"
        )
        assert version == "6"
    finally:
        await database.close()

    await _reset_public_schema(database_url)
    connection = await asyncpg.connect(database_url)
    try:
        await _apply_like_the_release_job(connection, CHANGES)
        fresh = await _structure(connection)
    finally:
        await connection.close()
    assert upgraded == fresh


@pytest.mark.asyncio
async def test_service_and_release_job_create_the_same_schema(database_url: str) -> None:
    """The schema that the service creates in an empty database equals the release job's.

    The order of the columns is not compared: the service creates the columns
    of scripts 0002 and 0003 in their statements, where the scripts add them
    to existing tables.
    """
    database = Database(database_url)
    await database.connect()
    try:
        await database.init_schema()
        created_by_service = await _structure(database.pool)
    finally:
        await database.close()

    await _reset_public_schema(database_url)
    connection = await asyncpg.connect(database_url)
    try:
        await _apply_like_the_release_job(connection, CHANGES)
        created_by_job = await _structure(connection)
    finally:
        await connection.close()
    assert sorted(_without_applied_list(created_by_service)) == sorted(
        _without_applied_list(created_by_job)
    )


@pytest.mark.asyncio
async def test_upgrade_keeps_site_accounts_and_removes_business_rows(database_url: str) -> None:
    """Accounts and their devices stay, business rows go, and the trigger functions follow."""
    connection = await asyncpg.connect(database_url)
    try:
        await _apply_like_the_release_job(connection, LAST_DEPLOYED_CHANGES)
        enterprise_id = "11111111-1111-1111-1111-111111111111"
        official_image_id = "22222222-2222-2222-2222-222222222222"
        await connection.execute(
            "INSERT INTO users(id, email, password_salt, password_hash, created_at)"
            " VALUES ('retained-user', 'retained@example.com', '\\x01', '\\x02',"
            " '2026-01-02T03:04:05.000Z')"
        )
        await connection.execute(
            "INSERT INTO devices(id, user_id, token_hash, registration_key_hash, name, created_at)"
            " VALUES ($1, $2, $3, $4, $5, $6)",
            "device-1",
            "retained-user",
            b"device",
            b"registration".ljust(32, b"-"),
            "Desktop",
            "2026-01-02T03:04:05.000Z",
        )
        await connection.execute(
            "INSERT INTO enterprises(id, name, owner_user_id, created_at)"
            " VALUES ($1, 'Discarded', 'retained-user', CURRENT_TIMESTAMP)",
            enterprise_id,
        )
        for image_id, owner, base, name in (
            (official_image_id, None, None, "Official"),
            ("33333333-3333-3333-3333-333333333333", enterprise_id, official_image_id, "Team"),
        ):
            await connection.execute(
                "INSERT INTO enterprise_images(id, enterprise_id, base_image_id, name, reference,"
                " architecture, runtime_contract_version, podium_version, baton_version,"
                " provider_versions, enabled, created_at)"
                " VALUES ($1, $2, $3, $4, $5, 'arm64', 1, '0.9.10', '0.9.10', '{}'::jsonb, true,"
                " CURRENT_TIMESTAMP)",
                image_id,
                owner,
                base,
                name,
                f"reference-{image_id}",
            )

        assert await _apply_like_the_release_job(connection, CHANGES) == PENDING_SCRIPTS

        email = await connection.fetchval("SELECT email FROM users WHERE id = 'retained-user'")
        assert email == "retained@example.com"
        devices = await connection.fetchval(
            "SELECT COUNT(*) FROM devices WHERE user_id = 'retained-user'"
        )
        assert devices == 1
        images = await connection.fetchval("SELECT COUNT(*) FROM team_images")
        assert images == 0
        membership = await connection.fetchrow(
            "SELECT t.id, t.name, m.role FROM team_memberships m"
            " JOIN teams t ON t.id = m.team_id WHERE m.user_id = 'retained-user'"
        )
        assert (membership["name"], membership["role"]) == ("user_default_team", "owner")
        teams = await connection.fetchval("SELECT COUNT(*) FROM teams")
        assert teams == 1
        released = sorted(path.name for path in LAST_DEPLOYED_CHANGES.glob("*.sql"))
        recorded = [
            row["name"]
            for row in await connection.fetch("SELECT name FROM schema_migrations ORDER BY name")
        ]
        assert recorded == sorted([*released, *PENDING_SCRIPTS])

        old_names = await connection.fetch(
            "SELECT 'relation ' || relname FROM pg_catalog.pg_class"
            " WHERE relnamespace = 'public'::regnamespace AND relname LIKE '%enterprise%'"
            " UNION ALL SELECT 'function ' || proname FROM pg_catalog.pg_proc"
            " WHERE pronamespace = 'public'::regnamespace AND proname LIKE '%enterprise%'"
            " UNION ALL SELECT 'constraint ' || conname FROM pg_catalog.pg_constraint"
            " WHERE connamespace = 'public'::regnamespace AND conname LIKE '%enterprise%'"
            " UNION ALL SELECT 'trigger ' || tgname FROM pg_catalog.pg_trigger"
            " WHERE tgrelid IN (SELECT oid FROM pg_catalog.pg_class"
            " WHERE relnamespace = 'public'::regnamespace)"
            " AND NOT tgisinternal AND tgname LIKE '%enterprise%'"
        )
        assert old_names == []
        sources = await connection.fetch(
            "SELECT proname, prosrc FROM pg_catalog.pg_proc"
            " WHERE pronamespace = 'public'::regnamespace"
            " AND proname = ANY($1::text[]) ORDER BY proname",
            ["validate_team_image", "validate_runtime_cluster_image"],
        )
        assert [row["proname"] for row in sources] == [
            "validate_runtime_cluster_image",
            "validate_team_image",
        ]
        for row in sources:
            assert "team_images" in row["prosrc"]
            assert "enterprise" not in row["prosrc"]

        official = await _insert_image(connection, None, None, "Official 2")
        image = await _insert_image(connection, membership["id"], official, "Team 2")
        await connection.execute(
            "INSERT INTO team_runtime_clusters(team_id, id, image_id, replicas, desired_replicas,"
            " max_baton_processes, shared_volume_id, state_storage, state, created_at, updated_at)"
            " VALUES ($1, $2, $3, 1, 1, 1, NULL, '{}'::jsonb, 'provisioning', CURRENT_TIMESTAMP,"
            " CURRENT_TIMESTAMP)",
            membership["id"],
            str(uuid.uuid4()),
            image,
        )

        await connection.execute(
            "UPDATE teams SET name = 'Kept Team' WHERE id = $1", membership["id"]
        )
        await connection.execute(
            (CHANGES / "20261210_0006_team_memberships.sql").read_text(encoding="utf-8")
        )
        name = await connection.fetchval("SELECT name FROM teams WHERE id = $1", membership["id"])
        assert name == "Kept Team"
        teams = await connection.fetchval("SELECT COUNT(*) FROM teams")
        assert teams == 1
    finally:
        await connection.close()


def test_scripts_of_released_tags_keep_their_name_and_content(tmp_path: Path) -> None:
    """A script that a release tag shipped is never renamed, removed, or changed."""
    try:
        released = _released_change_scripts(tmp_path)
    except (RuntimeError, subprocess.TimeoutExpired) as error:
        message = f"the release tags of the origin could not be read: {error}"
        if os.environ.get("CI"):
            pytest.fail(message)
        pytest.skip(message)

    changed = [
        f"{name} of {tag}"
        for tag, scripts in released.items()
        for name, blob_id in scripts.items()
        if not (CHANGES / name).is_file() or _blob_id(CHANGES / name) != blob_id
    ]
    assert changed == [], (
        "released change scripts were renamed, removed, or changed under database/changes; "
        "a released script is never edited, add a new script instead: " + ", ".join(changed)
    )
    for tag, scripts in released.items():
        stored = STORED_RELEASES / tag
        if stored.is_dir():
            copies = {path.name: _blob_id(path) for path in stored.glob("*.sql")}
            assert copies == scripts, f"tests/data/{tag} must hold the change scripts of {tag}"
