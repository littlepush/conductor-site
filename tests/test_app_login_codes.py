"""One-time App login code storage and exchange transaction tests."""

from __future__ import annotations

import asyncio

import asyncpg
import pytest

from conductor_service.db import Database
from conductor_service.store import Store

NOW = "2026-12-01T00:00:00.000Z"
CODE_EXPIRES_AT = "2026-12-01T00:01:00.000Z"
TOKEN_EXPIRES_AT = "2026-12-31T00:00:00.000Z"
CHALLENGE = "c" * 43


async def _open_store(service_config) -> tuple[Database, Store]:
    database = Database(service_config.database_url)
    await database.connect()
    await database.init_schema()
    store = Store(database)
    assert await store.create_user("user-1", "user@example.com", b"salt", b"hash", NOW)
    return database, store


async def _create_code(
    store: Store,
    *,
    code_hash: bytes = b"c" * 32,
    code_challenge: str = CHALLENGE,
    now: str = NOW,
    expires_at: str = CODE_EXPIRES_AT,
) -> None:
    await store.create_app_login_code(
        code_hash=code_hash,
        user_id="user-1",
        code_challenge=code_challenge,
        now=now,
        expires_at=expires_at,
    )


@pytest.mark.asyncio
async def test_exchange_consumes_code_and_creates_only_app_token(service_config) -> None:
    """A valid code creates one account token without changing devices or services."""
    database, store = await _open_store(service_config)
    try:
        await _create_code(store)

        result = await store.exchange_app_login_code(
            code_hash=b"c" * 32,
            code_challenge=CHALLENGE,
            token_hash=b"t" * 32,
            now=NOW,
            token_expires_at=TOKEN_EXPIRES_AT,
        )

        assert result is not None
        assert result.user_id == "user-1"
        assert result.email == "user@example.com"
        assert await store.get_user_by_app_token(b"t" * 32, NOW) is not None
        counts = await database.pool.fetchrow(
            "SELECT"
            " (SELECT COUNT(*) FROM app_login_codes) AS codes,"
            " (SELECT COUNT(*) FROM app_tokens) AS tokens,"
            " (SELECT COUNT(*) FROM devices) AS devices,"
            " (SELECT COUNT(*) FROM services) AS services"
        )
        assert tuple(counts) == (0, 1, 0, 0)
    finally:
        await database.close()


@pytest.mark.asyncio
async def test_wrong_challenge_does_not_consume_valid_code(service_config) -> None:
    """A wrong verifier challenge leaves the code available for the correct exchange."""
    database, store = await _open_store(service_config)
    try:
        await _create_code(store)

        rejected = await store.exchange_app_login_code(
            code_hash=b"c" * 32,
            code_challenge="w" * 43,
            token_hash=b"x" * 32,
            now=NOW,
            token_expires_at=TOKEN_EXPIRES_AT,
        )
        accepted = await store.exchange_app_login_code(
            code_hash=b"c" * 32,
            code_challenge=CHALLENGE,
            token_hash=b"t" * 32,
            now=NOW,
            token_expires_at=TOKEN_EXPIRES_AT,
        )

        assert rejected is None
        assert accepted is not None
        assert await database.pool.fetchval("SELECT COUNT(*) FROM app_tokens") == 1
    finally:
        await database.close()


@pytest.mark.asyncio
async def test_code_is_expired_at_exact_expiry_time(service_config) -> None:
    """The expires_at boundary is exclusive."""
    database, store = await _open_store(service_config)
    try:
        await _create_code(store, expires_at=NOW)

        result = await store.exchange_app_login_code(
            code_hash=b"c" * 32,
            code_challenge=CHALLENGE,
            token_hash=b"t" * 32,
            now=NOW,
            token_expires_at=TOKEN_EXPIRES_AT,
        )

        assert result is None
        assert await database.pool.fetchval("SELECT COUNT(*) FROM app_tokens") == 0
    finally:
        await database.close()


@pytest.mark.asyncio
async def test_creating_code_removes_expired_codes(service_config) -> None:
    """Signing a new code removes rows at or before the current time."""
    database, store = await _open_store(service_config)
    try:
        await _create_code(
            store,
            code_hash=b"x" * 32,
            now="2026-11-30T23:58:00.000Z",
            expires_at=NOW,
        )
        await _create_code(store, code_hash=b"y" * 32)

        rows = await database.pool.fetch("SELECT code_hash FROM app_login_codes")
        assert [bytes(row["code_hash"]) for row in rows] == [b"y" * 32]
    finally:
        await database.close()


@pytest.mark.asyncio
async def test_concurrent_exchange_succeeds_once(service_config) -> None:
    """Concurrent exchanges of one code create exactly one token."""
    database, store = await _open_store(service_config)
    try:
        await _create_code(store)

        results = await asyncio.gather(
            store.exchange_app_login_code(
                code_hash=b"c" * 32,
                code_challenge=CHALLENGE,
                token_hash=b"a" * 32,
                now=NOW,
                token_expires_at=TOKEN_EXPIRES_AT,
            ),
            store.exchange_app_login_code(
                code_hash=b"c" * 32,
                code_challenge=CHALLENGE,
                token_hash=b"b" * 32,
                now=NOW,
                token_expires_at=TOKEN_EXPIRES_AT,
            ),
        )

        assert sum(result is not None for result in results) == 1
        assert await database.pool.fetchval("SELECT COUNT(*) FROM app_tokens") == 1
        assert await database.pool.fetchval("SELECT COUNT(*) FROM app_login_codes") == 0
    finally:
        await database.close()


@pytest.mark.asyncio
async def test_token_insert_failure_restores_consumed_code(service_config) -> None:
    """A token write failure restores the code so a later exchange can succeed."""
    database, store = await _open_store(service_config)
    try:
        await store.create_app_token("user-1", b"duplicate", NOW, TOKEN_EXPIRES_AT)
        await _create_code(store)

        with pytest.raises(asyncpg.UniqueViolationError):
            await store.exchange_app_login_code(
                code_hash=b"c" * 32,
                code_challenge=CHALLENGE,
                token_hash=b"duplicate",
                now=NOW,
                token_expires_at=TOKEN_EXPIRES_AT,
            )
        assert await database.pool.fetchval("SELECT COUNT(*) FROM app_login_codes") == 1

        result = await store.exchange_app_login_code(
            code_hash=b"c" * 32,
            code_challenge=CHALLENGE,
            token_hash=b"new-token",
            now=NOW,
            token_expires_at=TOKEN_EXPIRES_AT,
        )
        assert result is not None
        assert await database.pool.fetchval("SELECT COUNT(*) FROM app_login_codes") == 0
    finally:
        await database.close()
