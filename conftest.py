"""Shared pytest configuration for the standalone service repository."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import tempfile
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import asyncpg
import pytest
import pytest_asyncio
from aiohttp.test_utils import TestClient, TestServer

from conductor_service.config import Config
from conductor_service.server import create_app

PUBLIC_URL = "https://conductor.example"
TEST_DATABASE_URL_ENV = "CONDUCTOR_SERVICE_TEST_DATABASE_URL"
DATABASE_SCRIPTS = sorted((Path(__file__).resolve().parent / "database" / "changes").glob("*.sql"))


async def _reset_schema_with_scripts(admin_url: str) -> None:
    """Recreate the public schema and apply every database change script.

    This mirrors the release db-migrate job, which runs the same scripts with
    psql; the service itself only verifies the result. asyncpg executes the
    multi-statement script through the simple query protocol.
    """
    admin = await asyncpg.connect(admin_url)
    try:
        await admin.execute("DROP SCHEMA public CASCADE")
        await admin.execute("CREATE SCHEMA public")
        for script in DATABASE_SCRIPTS:
            await admin.execute(script.read_text(encoding="utf-8"))
    finally:
        await admin.close()


def pytest_configure(config: pytest.Config) -> None:
    """Place pytest temporary files under the shared agent temporary directory."""
    if config.option.basetemp is not None:
        return
    root = Path.home() / ".agents" / "tmp"
    root.mkdir(parents=True, exist_ok=True)
    run_directory = Path(
        tempfile.mkdtemp(
            prefix="conductor-site-pytest-",
            dir=root,
        )
    )
    config.add_cleanup(lambda: shutil.rmtree(run_directory, ignore_errors=True))
    config.option.basetemp = run_directory / "pytest"


def _unused_tcp_port() -> int:
    """Reserve and release one loopback port for the local test server."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


@pytest.fixture(scope="session")
def postgres_admin_url(pytestconfig: pytest.Config) -> Iterator[str]:
    """Provide an admin URL from the environment or a temporary local PostgreSQL process."""
    configured_url = os.environ.get(TEST_DATABASE_URL_ENV)
    if configured_url:
        yield configured_url
        return

    initdb = shutil.which("initdb")
    postgres = shutil.which("postgres")
    pg_isready = shutil.which("pg_isready")
    if initdb is None or postgres is None or pg_isready is None:
        pytest.skip(f"set {TEST_DATABASE_URL_ENV} or install PostgreSQL test binaries")

    run_root = Path(pytestconfig.option.basetemp).parent
    data_directory = run_root / "postgres-data"
    subprocess.run(
        [
            initdb,
            "-D",
            str(data_directory),
            "--auth=trust",
            "--encoding=UTF8",
            "--no-locale",
            "--username=postgres",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    port = _unused_tcp_port()
    process = subprocess.Popen(
        [
            postgres,
            "-D",
            str(data_directory),
            "-h",
            "127.0.0.1",
            "-p",
            str(port),
            "-k",
            "",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            ready = subprocess.run(
                [pg_isready, "-h", "127.0.0.1", "-p", str(port)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if ready.returncode == 0:
                break
            if process.poll() is not None:
                stderr = process.communicate()[1]
                pytest.fail(
                    "the temporary PostgreSQL process stopped during startup: " + stderr.strip()
                )
            time.sleep(0.05)
        else:
            pytest.fail("the temporary PostgreSQL process did not become ready")
        yield f"postgresql://postgres@127.0.0.1:{port}/postgres"
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


@pytest_asyncio.fixture
async def database_url(postgres_admin_url: str) -> AsyncIterator[str]:
    """Give one test a freshly migrated public schema in the dedicated test database."""
    await _reset_schema_with_scripts(postgres_admin_url)
    try:
        yield postgres_admin_url
    finally:
        admin = await asyncpg.connect(postgres_admin_url)
        try:
            await admin.execute("DROP SCHEMA public CASCADE")
            await admin.execute("CREATE SCHEMA public")
        finally:
            await admin.close()


@pytest_asyncio.fixture
async def service_config(database_url: str) -> Config:
    """Return service settings for an isolated database and deterministic public origin."""
    return Config(
        host="127.0.0.1",
        port=0,
        database_url=database_url,
        public_url=PUBLIC_URL,
    )


@pytest_asyncio.fixture
async def client(service_config: Config) -> AsyncIterator[TestClient]:
    """Run the real application with PostgreSQL and all request middleware."""
    async with TestClient(TestServer(create_app(service_config))) as test_client:
        yield test_client
