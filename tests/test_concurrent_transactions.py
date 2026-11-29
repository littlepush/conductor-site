"""PostgreSQL transaction tests using independent application connections."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import TypeVar

import asyncpg
import pytest
import pytest_asyncio
from aiohttp.test_utils import TestClient, TestServer

from conductor_service.config import Config
from conductor_service.ids import format_epoch, new_uuid, now_epoch, now_ts
from conductor_service.keys import KEY_DB, KEY_STORE
from conductor_service.security import sha256_digest
from conductor_service.server import create_app
from conductor_service.store import (
    ConsumedDevice,
    ExternalAccountResult,
    ExternalLoginRequest,
    Store,
)
from helpers import PASSWORD, PUBLIC_URL

T = TypeVar("T")


@pytest_asyncio.fixture
async def concurrent_clients(
    service_config: Config,
) -> AsyncIterator[tuple[TestClient, TestClient]]:
    """Run two service instances with separate pools against one test database."""
    first = TestClient(TestServer(create_app(service_config)))
    second = TestClient(TestServer(create_app(service_config)))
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


@pytest.mark.asyncio
async def test_same_email_registration_creates_one_user(
    concurrent_clients: tuple[TestClient, TestClient],
) -> None:
    """Concurrent registrations return one success and one conflict for one email."""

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
) -> None:
    """Concurrent requests for one external identity return one local account."""
    first_store, second_store = _stores(concurrent_clients)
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
) -> None:
    """Concurrent consumers issue one device and service from one approved code."""
    first_store, second_store = _stores(concurrent_clients)
    user_id = new_uuid()
    created_at = now_ts()
    code_hash = sha256_digest("shared-device-code")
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

    async def consume(store: Store, suffix: str) -> ConsumedDevice | None:
        return await store.consume_device_code(
            code_hash=code_hash,
            now=created_at,
            device_id=f"device-{suffix}",
            device_token_hash=sha256_digest(f"device-token-{suffix}"),
            service_id=f"service-{suffix}",
            created_at=created_at,
        )

    results = await _run_together(
        lambda: consume(first_store, "first"),
        lambda: consume(second_store, "second"),
    )

    assert sum(result is not None for result in results) == 1
    counts = (
        await concurrent_clients[0]
        .app[KEY_DB]
        .pool.fetchrow(
            "SELECT (SELECT COUNT(*) FROM device_codes) AS codes,"
            " (SELECT COUNT(*) FROM devices) AS devices,"
            " (SELECT COUNT(*) FROM services) AS services"
        )
    )
    assert dict(counts) == {"codes": 0, "devices": 1, "services": 1}


@pytest.mark.asyncio
async def test_same_external_state_is_consumed_once(
    concurrent_clients: tuple[TestClient, TestClient],
) -> None:
    """Concurrent callbacks can consume one matching external state only once."""
    first_store, second_store = _stores(concurrent_clients)
    state_hash = sha256_digest("shared-state")
    browser_hash = sha256_digest("shared-browser")
    now = now_ts()
    await first_store.create_external_login_request(
        state_hash=state_hash,
        browser_hash=browser_hash,
        provider="github",
        issuer="https://github.com",
        client_id="client-id",
        verifier="v" * 43,
        nonce=None,
        next_path="/services",
        now=now,
        expires_at=format_epoch(now_epoch() + 300),
    )

    async def consume(store: Store) -> ExternalLoginRequest | None:
        return await store.consume_external_login_request(
            state_hash=state_hash,
            browser_hash=browser_hash,
            provider="github",
            issuer="https://github.com",
            client_id="client-id",
            now=now,
        )

    results = await _run_together(lambda: consume(first_store), lambda: consume(second_store))

    assert sum(result is not None for result in results) == 1
    remaining = (
        await concurrent_clients[0]
        .app[KEY_DB]
        .pool.fetchval("SELECT COUNT(*) FROM external_login_requests")
    )
    assert remaining == 0


@pytest.mark.asyncio
async def test_rate_limit_boundary_allows_exact_limit(
    concurrent_clients: tuple[TestClient, TestClient],
) -> None:
    """Concurrent requests at the fixed-window boundary return one 201 and one 429."""
    first, second = concurrent_clients
    for _ in range(4):
        response = await first.post("/api/conductor/register", data="not-json")
        assert response.status == 400
        await response.read()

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
    retry_after = next(value for status, value in results if status == 429)
    assert retry_after is not None and 1 <= retry_after <= 3600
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
