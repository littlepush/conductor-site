"""PostgreSQL transaction tests using independent application connections."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import TypeVar

import asyncpg
import pytest
import pytest_asyncio
from aiohttp.test_utils import TestClient, TestServer

import conductor_service.ratelimit as ratelimit_module
from conductor_service.config import Config, OAuthClientConfig
from conductor_service.external_providers import ExternalIdentity, GitHubProvider
from conductor_service.ids import format_epoch, new_uuid, now_epoch, now_ts
from conductor_service.keys import KEY_DB, KEY_STORE
from conductor_service.ratelimit import RateLimiter
from conductor_service.security import sha256_digest
from conductor_service.server import create_app
from conductor_service.store import ExternalAccountResult, ExternalLoginRequest, Store
from helpers import PASSWORD, PUBLIC_URL, poll_device, session_cookie

T = TypeVar("T")


@pytest_asyncio.fixture
async def concurrent_clients(
    service_config: Config,
) -> AsyncIterator[tuple[TestClient, TestClient]]:
    """Run two service instances with separate pools against one test database."""
    config = Config(
        host=service_config.host,
        port=service_config.port,
        database_url=service_config.database_url,
        public_url=service_config.public_url,
        github=OAuthClientConfig("github-client", "github-secret"),
    )
    first = TestClient(TestServer(create_app(config)))
    second = TestClient(TestServer(create_app(config)))
    await asyncio.gather(first.start_server(), second.start_server())
    try:
        async with (
            first.app[KEY_DB].pool.acquire() as first_connection,
            second.app[KEY_DB].pool.acquire() as second_connection,
        ):
            first_pid, second_pid = await asyncio.gather(
                first_connection.fetchval("SELECT pg_backend_pid()"),
                second_connection.fetchval("SELECT pg_backend_pid()"),
            )
        assert first_pid != second_pid
        yield first, second
    finally:
        await asyncio.gather(first.close(), second.close())


async def _run_together(*calls: Callable[[], Awaitable[T]]) -> list[T]:
    """Release prepared operations together so neither call is intentionally first."""
    ready = asyncio.Barrier(len(calls))

    async def run(call: Callable[[], Awaitable[T]]) -> T:
        await ready.wait()
        return await call()

    return list(await asyncio.gather(*(run(call) for call in calls)))


def _stores(clients: tuple[TestClient, TestClient]) -> tuple[Store, Store]:
    """Return the stores backed by the two independent application pools."""
    return clients[0].app[KEY_STORE], clients[1].app[KEY_STORE]


def _synchronize_user_inserts(monkeypatch: pytest.MonkeyPatch) -> set[int]:
    """Wait after both user inserts have acquired and queried their connections."""
    original_fetchval = asyncpg.Pool.fetchval
    ready = asyncio.Barrier(2)
    backend_pids: set[int] = set()

    async def fetchval_after_database_entry(
        pool: asyncpg.Pool,
        query: str,
        *args: object,
        column: int = 0,
        timeout: float | None = None,
    ) -> object:
        if not query.startswith("INSERT INTO users"):
            return await original_fetchval(pool, query, *args, column=column, timeout=timeout)
        async with pool.acquire() as connection:
            backend_pid = await connection.fetchval("SELECT pg_backend_pid()")
            assert isinstance(backend_pid, int)
            backend_pids.add(backend_pid)
            await ready.wait()
            return await connection.fetchval(query, *args, column=column, timeout=timeout)

    monkeypatch.setattr(asyncpg.Pool, "fetchval", fetchval_after_database_entry)
    return backend_pids


def _synchronize_next_store_transactions(
    monkeypatch: pytest.MonkeyPatch,
) -> set[int]:
    """Wait after the next two store transactions have queried their connections."""
    original_transaction = Store._transaction
    ready = asyncio.Barrier(2)
    backend_pids: set[int] = set()
    remaining = 2

    @asynccontextmanager
    async def transaction_after_database_entry(
        store: Store,
    ) -> AsyncIterator[asyncpg.Connection]:
        nonlocal remaining
        async with original_transaction(store) as connection:
            if remaining > 0:
                remaining -= 1
                backend_pid = await connection.fetchval("SELECT pg_backend_pid()")
                assert isinstance(backend_pid, int)
                backend_pids.add(backend_pid)
                await ready.wait()
            yield connection

    monkeypatch.setattr(Store, "_transaction", transaction_after_database_entry)
    return backend_pids


@pytest.mark.asyncio
async def test_same_email_registration_creates_one_user(
    concurrent_clients: tuple[TestClient, TestClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Concurrent registrations return one success and one conflict for one email."""
    backend_pids = _synchronize_user_inserts(monkeypatch)

    async def register(client: TestClient) -> tuple[int, dict]:
        response = await client.post(
            "/api/conductor/register",
            json={"email": "shared@example.com", "password": PASSWORD},
            headers={"Origin": PUBLIC_URL},
        )
        return response.status, await response.json()

    results = await _run_together(
        lambda: register(concurrent_clients[0]),
        lambda: register(concurrent_clients[1]),
    )

    assert sorted(status for status, _body in results) == [201, 409]
    assert len(backend_pids) == 2
    conflict = next(body for status, body in results if status == 409)
    assert conflict["error"]["code"] == "conflict"
    counts = (
        await concurrent_clients[0]
        .app[KEY_DB]
        .pool.fetchrow(
            "SELECT (SELECT COUNT(*) FROM users) AS users,"
            " (SELECT COUNT(*) FROM web_sessions) AS sessions"
        )
    )
    assert dict(counts) == {"users": 1, "sessions": 1}


@pytest.mark.asyncio
async def test_same_external_identity_creates_one_user(
    concurrent_clients: tuple[TestClient, TestClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Concurrent requests for one external identity return one local account."""
    first_store, second_store = _stores(concurrent_clients)
    backend_pids = _synchronize_next_store_transactions(monkeypatch)
    user_ids = (new_uuid(), new_uuid())
    created_at = now_ts()

    async def create(store: Store, user_id: str) -> ExternalAccountResult:
        return await store.find_or_create_external_user(
            issuer="https://identity.example",
            subject="shared-subject",
            email="external@example.com",
            user_id=user_id,
            password_salt=b"s" * 16,
            password_hash=b"h" * 32,
            created_at=created_at,
        )

    results = await _run_together(
        lambda: create(first_store, user_ids[0]),
        lambda: create(second_store, user_ids[1]),
    )

    assert {result.status for result in results} == {"created", "existing"}
    assert len({result.user_id for result in results}) == 1
    assert len(backend_pids) == 2
    counts = (
        await concurrent_clients[0]
        .app[KEY_DB]
        .pool.fetchrow(
            "SELECT (SELECT COUNT(*) FROM users) AS users,"
            " (SELECT COUNT(*) FROM external_identities) AS identities"
        )
    )
    assert dict(counts) == {"users": 1, "identities": 1}


@pytest.mark.asyncio
async def test_same_device_code_is_consumed_once(
    concurrent_clients: tuple[TestClient, TestClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Concurrent HTTP polls return one device token from one approved code."""
    first, second = concurrent_clients
    first_store, _second_store = _stores(concurrent_clients)
    user_id = new_uuid()
    created_at = now_ts()
    device_code = "shared-device-code"
    code_hash = sha256_digest(device_code)
    user_code_hash = sha256_digest("SHARED23")
    assert await first_store.create_user(
        user_id,
        "device-owner@example.com",
        b"s" * 16,
        b"h" * 32,
        created_at,
    )
    await first_store.create_device_code(
        code_hash,
        user_code_hash,
        "Concurrent Mac",
        created_at,
        format_epoch(now_epoch() + 300),
    )
    assert await first_store.approve_device_code(user_code_hash, user_id, created_at) == "ok"

    original_limit_check = RateLimiter.check

    async def allow_parallel_code_poll(
        limiter: RateLimiter, scope: str, subject: str
    ) -> tuple[bool, int]:
        if scope == "device_poll_code":
            return True, 0
        return await original_limit_check(limiter, scope, subject)

    original_get_device_code = Store.get_device_code
    approved_reads = asyncio.Barrier(2)

    async def read_approved_together(
        store: Store, requested_hash: bytes, now: str
    ) -> asyncpg.Record | None:
        row = await original_get_device_code(store, requested_hash, now)
        assert row is not None and row["status"] == "approved"
        await approved_reads.wait()
        return row

    monkeypatch.setattr(RateLimiter, "check", allow_parallel_code_poll)
    monkeypatch.setattr(Store, "get_device_code", read_approved_together)

    results = await _run_together(
        lambda: poll_device(first, device_code),
        lambda: poll_device(second, device_code),
    )

    assert sorted(status for status, _body in results) == [200, 404]
    issued = [body for status, body in results if status == 200]
    assert len(issued) == 1
    assert issued[0]["status"] == "approved"
    assert issued[0]["device_token"]
    rejected = next(body for status, body in results if status == 404)
    assert rejected["error"]["code"] == "not_found"
    counts = await first.app[KEY_DB].pool.fetchrow(
        "SELECT (SELECT COUNT(*) FROM device_codes) AS codes,"
        " (SELECT COUNT(*) FROM devices) AS devices,"
        " (SELECT COUNT(*) FROM services) AS services"
    )
    assert dict(counts) == {"codes": 0, "devices": 1, "services": 1}


@pytest.mark.asyncio
async def test_same_external_state_is_consumed_once(
    concurrent_clients: tuple[TestClient, TestClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Concurrent callbacks consume one state and issue one login session."""
    first, second = concurrent_clients
    first_store, _second_store = _stores(concurrent_clients)
    state = "s" * 43
    browser_binding = "b" * 43
    now = now_ts()
    await first_store.create_external_login_request(
        state_hash=sha256_digest(state),
        browser_hash=sha256_digest(browser_binding),
        provider="github",
        issuer="https://github.com",
        client_id="github-client",
        verifier="v" * 43,
        nonce=None,
        next_path="/services",
        now=now,
        expires_at=format_epoch(now_epoch() + 300),
    )

    original_consume = Store.consume_external_login_request
    callback_reads = asyncio.Barrier(2)

    async def consume_together(
        store: Store,
        *,
        state_hash: bytes,
        browser_hash: bytes,
        provider: str,
        issuer: str,
        client_id: str,
        now: str,
    ) -> ExternalLoginRequest | None:
        await callback_reads.wait()
        return await original_consume(
            store,
            state_hash=state_hash,
            browser_hash=browser_hash,
            provider=provider,
            issuer=issuer,
            client_id=client_id,
            now=now,
        )

    async def exchange_identity(
        provider: GitHubProvider,
        *,
        code: str,
        verifier: str,
        nonce: str | None,
    ) -> ExternalIdentity:
        assert provider.provider_id == "github"
        assert code == "provider-code"
        assert verifier == "v" * 43
        assert nonce is None
        return ExternalIdentity(
            issuer="https://github.com",
            subject="concurrent-subject",
            email="callback@example.com",
        )

    monkeypatch.setattr(Store, "consume_external_login_request", consume_together)
    monkeypatch.setattr(GitHubProvider, "exchange_identity", exchange_identity)
    callback_path = f"/api/conductor/auth/github/callback?state={state}&code=provider-code"
    cookie_name = f"__Host-conductor_login_{state}"

    async def callback(client: TestClient) -> tuple[int, str, str | None]:
        response = await client.get(
            callback_path,
            headers={"Cookie": f"{cookie_name}={browser_binding}"},
            allow_redirects=False,
        )
        await response.read()
        return response.status, response.headers["Location"], session_cookie(response)

    results = await _run_together(lambda: callback(first), lambda: callback(second))

    assert [status for status, _location, _cookie in results] == [303, 303]
    assert {location for _status, location, _cookie in results} == {
        "/services",
        "/login?error=expired",
    }
    cookies = [cookie for _status, _location, cookie in results if cookie is not None]
    assert len(cookies) == 1
    counts = await first.app[KEY_DB].pool.fetchrow(
        "SELECT (SELECT COUNT(*) FROM external_login_requests) AS requests,"
        " (SELECT COUNT(*) FROM users) AS users,"
        " (SELECT COUNT(*) FROM web_sessions) AS sessions"
    )
    assert dict(counts) == {"requests": 0, "users": 1, "sessions": 1}


@pytest.mark.asyncio
async def test_rate_limit_boundary_allows_exact_limit(
    concurrent_clients: tuple[TestClient, TestClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Concurrent requests at the fixed-window boundary return one 201 and one 429."""
    first, second = concurrent_clients
    fixed_epoch = 1_800_000_123

    def fixed_now() -> int:
        return fixed_epoch

    class FixedClock:
        @staticmethod
        def time() -> int:
            return fixed_epoch

    monkeypatch.setattr(ratelimit_module, "now_epoch", fixed_now)
    monkeypatch.setattr(ratelimit_module, "time", FixedClock)
    for _ in range(4):
        response = await first.post("/api/conductor/register", data="not-json")
        assert response.status == 400
        await response.read()
    backend_pids = _synchronize_next_store_transactions(monkeypatch)

    async def register(client: TestClient, email: str) -> tuple[int, int | None]:
        response = await client.post(
            "/api/conductor/register",
            json={"email": email, "password": PASSWORD},
            headers={"Origin": PUBLIC_URL},
        )
        retry_after = response.headers.get("Retry-After")
        await response.read()
        return response.status, int(retry_after) if retry_after is not None else None

    results = await _run_together(
        lambda: register(first, "boundary-first@example.com"),
        lambda: register(second, "boundary-second@example.com"),
    )

    assert sorted(status for status, _retry_after in results) == [201, 429]
    assert len(backend_pids) == 2
    retry_after = next(value for status, value in results if status == 429)
    assert retry_after == 3600 - fixed_epoch % 3600
    attempts = await first.app[KEY_DB].pool.fetchval(
        "SELECT attempts FROM rate_limits WHERE scope = 'register_ip'"
    )
    assert attempts == 5


@pytest.mark.asyncio
async def test_service_insert_failure_rolls_back_device_and_code(
    concurrent_clients: tuple[TestClient, TestClient],
) -> None:
    """A service insert failure keeps its code and removes its attempted device."""
    store, _other_store = _stores(concurrent_clients)
    user_id = new_uuid()
    created_at = now_ts()
    assert await store.create_user(
        user_id,
        "rollback-owner@example.com",
        b"s" * 16,
        b"h" * 32,
        created_at,
    )

    async def create_approved_code(label: str) -> bytes:
        code_hash = sha256_digest(f"device-code-{label}")
        user_code_hash = sha256_digest(f"user-code-{label}")
        await store.create_device_code(
            code_hash,
            user_code_hash,
            f"Device {label}",
            created_at,
            format_epoch(now_epoch() + 300),
        )
        assert await store.approve_device_code(user_code_hash, user_id, created_at) == "ok"
        return code_hash

    first_code_hash = await create_approved_code("first")
    consumed = await store.consume_device_code(
        code_hash=first_code_hash,
        now=created_at,
        device_id="existing-device",
        device_token_hash=sha256_digest("existing-token"),
        service_id="existing-service",
        created_at=created_at,
    )
    assert consumed is not None

    second_code_hash = await create_approved_code("second")
    with pytest.raises(asyncpg.UniqueViolationError):
        await store.consume_device_code(
            code_hash=second_code_hash,
            now=created_at,
            device_id="rolled-back-device",
            device_token_hash=sha256_digest("rolled-back-token"),
            service_id="existing-service",
            created_at=created_at,
        )

    database = concurrent_clients[0].app[KEY_DB].pool
    code = await database.fetchrow(
        "SELECT status, user_id FROM device_codes WHERE code_hash = $1", second_code_hash
    )
    assert code is not None
    assert dict(code) == {"status": "approved", "user_id": user_id}
    assert (
        await database.fetchval("SELECT COUNT(*) FROM devices WHERE id = 'rolled-back-device'") == 0
    )
    counts = await database.fetchrow(
        "SELECT (SELECT COUNT(*) FROM devices) AS devices,"
        " (SELECT COUNT(*) FROM services) AS services"
    )
    assert dict(counts) == {"devices": 1, "services": 1}
