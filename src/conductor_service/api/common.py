"""Shared request helpers for the account APIs: credentials, cookies, URLs.

Authentication reads (design doc §4): browsers authenticate with the
``conductor_session`` host cookie, iOS sends the account token as an
``Authorization: Bearer`` value, podium devices send their device token the
same way. Token digests are looked up in the store; expired rows simply do
not match. The client IP always comes from the direct transport peer, never
from a header (design doc §6).

Usage examples:
    user = await current_web_user(request)
    device = await bearer_device(request)
    attach_session_cookie(response, token)
"""

from __future__ import annotations

import asyncpg
from aiohttp import web

from conductor_service.config import Config
from conductor_service.ids import SECONDS_PER_DAY, format_epoch, normalize_email, now_epoch, now_ts
from conductor_service.keys import KEY_STORE
from conductor_service.security import new_web_session_token, sha256_digest

SESSION_COOKIE_NAME = "conductor_session"
WEB_SESSION_DAYS = 7


def peer_ip(request: web.Request) -> str:
    """The direct connection's IP (rate-limit subject; never a forwarded header)."""
    transport = request.transport
    peer = transport.get_extra_info("peername") if transport is not None else None
    if isinstance(peer, tuple) and peer:
        return str(peer[0])
    return "unknown"


def session_token(request: web.Request) -> str | None:
    """The browser session credential from the host cookie (None when absent)."""
    return request.cookies.get(SESSION_COOKIE_NAME)


def attach_session_cookie(response: web.Response, token: str) -> None:
    """Set the host-only session cookie with the design doc §4 attributes."""
    response.set_cookie(
        SESSION_COOKIE_NAME,
        token,
        path="/",
        httponly=True,
        secure=True,
        samesite="Lax",
    )


def clear_session_cookie(response: web.Response) -> None:
    """Expire the session cookie on logout."""
    response.set_cookie(
        SESSION_COOKIE_NAME,
        "",
        path="/",
        httponly=True,
        secure=True,
        samesite="Lax",
        max_age=0,
    )


async def issue_web_session(
    request: web.Request, user_id: str, response: web.Response
) -> web.Response:
    """Create a seven-day browser session and attach its host-only cookie."""
    token = new_web_session_token()
    await request.app[KEY_STORE].create_web_session(
        user_id=user_id,
        token_hash=sha256_digest(token),
        created_at=now_ts(),
        expires_at=format_epoch(now_epoch() + WEB_SESSION_DAYS * SECONDS_PER_DAY),
    )
    attach_session_cookie(response, token)
    return response


def bearer_token(request: web.Request) -> str | None:
    """The bearer credential of the Authorization header (None when absent or malformed)."""
    header = request.headers.get("Authorization")
    if not header:
        return None
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


async def current_web_user(request: web.Request) -> asyncpg.Record | None:
    """The account behind the session cookie (None when the cookie is absent or expired)."""
    token = session_token(request)
    if not token:
        return None
    store = request.app[KEY_STORE]
    return await store.get_user_by_web_session(sha256_digest(token), now_ts())


async def current_bearer_user(request: web.Request) -> asyncpg.Record | None:
    """The account behind an iOS app token (None when absent or expired)."""
    token = bearer_token(request)
    if not token:
        return None
    store = request.app[KEY_STORE]
    return await store.get_user_by_app_token(sha256_digest(token), now_ts())


async def current_web_or_bearer_user(request: web.Request) -> asyncpg.Record | None:
    """Cookie first, then iOS bearer token (the /services contract, design doc §6)."""
    user = await current_web_user(request)
    if user is not None:
        return user
    return await current_bearer_user(request)


async def bearer_device(request: web.Request) -> asyncpg.Record | None:
    """The device behind a device bearer token (None when absent or revoked)."""
    token = bearer_token(request)
    if not token:
        return None
    store = request.app[KEY_STORE]
    return await store.get_device_by_token_hash(sha256_digest(token))


def subject_email(email: str) -> str:
    """The rate-limit subject for an email: strip, lowercase (unknown emails count too)."""
    return normalize_email(email)


def service_urls(config: Config, service_id: str) -> tuple[str, str]:
    """(web_url, app_base_url) for one service under the public origin (design doc §4, §6)."""
    base = f"{config.public_url}/p/{service_id}"
    return f"{base}/web/", base
