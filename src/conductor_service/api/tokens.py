"""PAT APIs: exchange credentials for a token and revoke the current one.

The exchange shares the login rate limits (design doc §6: ``login_email`` and
``login_ip`` count website logins and token exchanges together). The raw
token exists only in the 201 response; the store keeps its SHA-256 digest
with a fixed 30-day expiry. Revocation takes effect immediately.

Usage examples (HTTP):
    POST   /api/conductor/app-tokens          {"email": "...", "password": "..."} -> 201
    POST   /api/conductor/app-tokens/exchange {"code": "...", "code_verifier": "..."} -> 201
    DELETE /api/conductor/app-tokens/current  (Authorization: Bearer <token>) -> 204
"""

from __future__ import annotations

import asyncio

from aiohttp import web

from conductor_service.access import KEY_CLIENT_FLOWS
from conductor_service.api.common import bearer_token, peer_ip, subject_email
from conductor_service.errors import (
    bad_request,
    ensure_no_request_fields,
    parse_json_body,
    too_many_requests,
    unauthorized,
)
from conductor_service.external_providers import pkce_challenge
from conductor_service.ids import SECONDS_PER_DAY, format_epoch, now_epoch, now_ts
from conductor_service.keys import KEY_RATE_LIMITER, KEY_STORE
from conductor_service.security import (
    is_urlsafe_token_32,
    new_app_token,
    sha256_digest,
    verify_password,
    verify_unknown_user,
)

APP_TOKEN_DAYS = 30

_ACCOUNT_FIELDS = {"email": str, "password": str}
_CODE_EXCHANGE_FIELDS = {"code": str, "code_verifier": str}


async def handle_create_app_token(request: web.Request) -> web.Response:
    """POST /api/conductor/app-tokens: verify the credentials and mint a token."""
    limiter = request.app[KEY_RATE_LIMITER]
    allowed, retry_after = await limiter.check("login_ip", peer_ip(request))
    if not allowed:
        return too_many_requests(retry_after)
    body = await parse_json_body(request, _ACCOUNT_FIELDS)
    if body is None:
        return bad_request("email and password are required strings")
    email = subject_email(body["email"])
    password = body["password"]
    allowed, retry_after = await limiter.check("login_email", email)
    if not allowed:
        return too_many_requests(retry_after)
    store = request.app[KEY_STORE]
    user = await store.get_user_by_email(email)
    if user is None:
        await asyncio.to_thread(verify_unknown_user, password)
        return unauthorized("email or password is incorrect")
    verified = await asyncio.to_thread(
        verify_password, password, user["password_salt"], user["password_hash"]
    )
    if not verified:
        return unauthorized("email or password is incorrect")
    token = new_app_token()
    expires_at = format_epoch(now_epoch() + APP_TOKEN_DAYS * SECONDS_PER_DAY)
    await store.create_app_token(
        user_id=user["id"],
        token_hash=sha256_digest(token),
        created_at=now_ts(),
        expires_at=expires_at,
    )
    return web.json_response(
        {
            "token": token,
            "expires_at": expires_at,
            "user": {"id": user["id"], "email": user["email"]},
        },
        status=201,
    )


async def handle_exchange_app_login_code(request: web.Request) -> web.Response:
    """POST /api/conductor/app-tokens/exchange: consume a code and mint a token."""
    limiter = request.app[KEY_RATE_LIMITER]
    allowed, retry_after = await limiter.check("login_ip", peer_ip(request))
    if not allowed:
        return _no_store(too_many_requests(retry_after))
    if request.content_type != "application/json":
        return _no_store(bad_request("request body must use application/json"))
    body = await parse_json_body(request, _CODE_EXCHANGE_FIELDS)
    if body is None or not all(is_urlsafe_token_32(body[field]) for field in body):
        return _no_store(bad_request("code and code_verifier must be 32-byte base64url strings"))

    now = now_epoch()
    token = new_app_token()
    expires_at = format_epoch(now + APP_TOKEN_DAYS * SECONDS_PER_DAY)
    exchange = await request.app[KEY_STORE].exchange_app_login_code(
        code_hash=sha256_digest(body["code"]),
        code_challenge=pkce_challenge(body["code_verifier"]),
        token_hash=sha256_digest(token),
        now=format_epoch(now),
        token_expires_at=expires_at,
    )
    if exchange is None:
        return _no_store(unauthorized("login code is invalid or expired"))
    return _no_store(
        web.json_response(
            {
                "token": token,
                "expires_at": expires_at,
                "user": {"id": exchange.user_id, "email": exchange.email},
            },
            status=201,
        )
    )


async def handle_delete_current_app_token(request: web.Request) -> web.Response:
    """DELETE /api/conductor/app-tokens/current: revoke the bearer token in the request."""
    reject = await ensure_no_request_fields(request)
    if reject is not None:
        return reject
    token = bearer_token(request)
    if not token:
        return unauthorized()
    store = request.app[KEY_STORE]
    user = await store.get_user_by_app_token(sha256_digest(token), now_ts())
    if user is None:
        return unauthorized()
    token_hash = sha256_digest(token)
    await store.delete_app_token(token_hash)
    await request.app[KEY_CLIENT_FLOWS].disconnect_pat(token_hash)
    return web.Response(status=204)


def _no_store(response: web.Response) -> web.Response:
    response.headers["Cache-Control"] = "no-store"
    return response
