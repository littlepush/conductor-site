"""Site administration tokens: hashed credentials for the site administration API.

Site admin tokens authenticate automated callers such as the release
pipeline. The plaintext token is shown once at creation time; only its
SHA-256 digest is stored.

Usage example:
    token_id, plaintext = new_admin_token()
    await create_admin_token(database, token_id, "release-pipeline", plaintext, now)
    record = await authenticate_admin_token(database, plaintext, now)
"""

from __future__ import annotations

import secrets
import uuid
from datetime import datetime

import asyncpg

from conductor_service.db import Database
from conductor_service.security import is_urlsafe_token_32, sha256_digest


def new_admin_token() -> tuple[str, str]:
    """Return a new (id, plaintext token) pair; the token is a 32-byte base64url string."""
    return str(uuid.uuid4()), secrets.token_urlsafe(32)


async def create_admin_token(
    database: Database, token_id: str, label: str, plaintext: str, now: datetime
) -> None:
    """Store one hashed admin token; raises on duplicate id."""
    if not 1 <= len(label.strip()) <= 80:
        raise ValueError("label must contain 1 to 80 characters")
    if not is_urlsafe_token_32(plaintext):
        raise ValueError("the token must be a 32-byte base64url string")
    await database.pool.execute(
        "INSERT INTO site_admin_tokens(id, label, token_hash, created_at)"
        " VALUES ($1, $2, $3, $4)",
        uuid.UUID(token_id),
        label.strip(),
        sha256_digest(plaintext),
        now,
    )


async def authenticate_admin_token(
    database: Database, plaintext: str | None, now: datetime
) -> asyncpg.Record | None:
    """Return the active token row for a bearer token, or None; updates last_used_at."""
    if plaintext is None or not is_urlsafe_token_32(plaintext):
        return None
    row = await database.pool.fetchrow(
        "UPDATE site_admin_tokens SET last_used_at = $2"
        " WHERE token_hash = $1 AND revoked_at IS NULL"
        " RETURNING id, label",
        sha256_digest(plaintext),
        now,
    )
    return row


async def revoke_admin_token(database: Database, token_id: str, now: datetime) -> bool:
    """Revoke one token by id; returns True when the token existed and was active."""
    updated = await database.pool.fetchval(
        "UPDATE site_admin_tokens SET revoked_at = $2"
        " WHERE id = $1 AND revoked_at IS NULL RETURNING id",
        uuid.UUID(token_id),
        now,
    )
    return updated is not None
