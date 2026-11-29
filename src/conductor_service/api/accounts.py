"""Account APIs: register, login, logout and who-am-i (design doc §6).

Browsers get the session cookie at register/login; logout invalidates the
session row immediately and expires the cookie. Wrong password and unknown
email return the same 401 message, and both burn one scrypt run, so neither
the response nor its timing reveals whether an account exists. Rate limits
count on arrival: register per IP, login per IP and per normalized email
(design doc §6).

Usage examples (HTTP):
    POST /api/conductor/register  {"email": "...", "password": "..."}  -> 201
    POST /api/conductor/login     {"email": "...", "password": "..."}  -> 200
    POST /api/conductor/logout                                          -> 204
    GET  /api/conductor/me                                              -> 200
"""

from __future__ import annotations

import asyncio

from aiohttp import web

from conductor_service.api.common import (
    clear_session_cookie,
    current_web_or_bearer_user,
    current_web_user,
    issue_web_session,
    peer_ip,
    session_token,
    subject_email,
)
from conductor_service.errors import (
    bad_request,
    ensure_no_request_fields,
    parse_json_body,
    too_many_requests,
    unauthorized,
)
from conductor_service.ids import new_uuid, now_ts
from conductor_service.keys import KEY_RATE_LIMITER, KEY_STORE
from conductor_service.security import (
    hash_password,
    sha256_digest,
    verify_password,
    verify_unknown_user,
)
from conductor_service.validation import is_valid_email, is_valid_password

_ACCOUNT_FIELDS = {"email": str, "password": str}


async def handle_register(request: web.Request) -> web.Response:
    """POST /api/conductor/register: create the account and start its first session."""
    limiter = request.app[KEY_RATE_LIMITER]
    allowed, retry_after = await limiter.check("register_ip", peer_ip(request))
    if not allowed:
        return too_many_requests(retry_after)
    body = await parse_json_body(request, _ACCOUNT_FIELDS)
    if body is None:
        return bad_request("email and password are required strings")
    email_raw = body["email"]
    password = body["password"]
    if not is_valid_email(email_raw.strip()):
        return bad_request("email must be a valid address")
    if not is_valid_password(password):
        return bad_request("password must be 12 to 128 characters")
    email = subject_email(email_raw)
    store = request.app[KEY_STORE]
    salt, digest = await asyncio.to_thread(hash_password, password)
    user_id = new_uuid()
    created_at = now_ts()
    if not await store.create_user(user_id, email, salt, digest, created_at):
        return web.json_response(
            {"error": {"code": "conflict", "message": "email is already registered"}}, status=409
        )
    return await _start_web_session(request, user_id, email, status=201)


async def handle_login(request: web.Request) -> web.Response:
    """POST /api/conductor/login: verify the credentials and start a web session."""
    limiter = request.app[KEY_RATE_LIMITER]
    allowed, retry_after = await limiter.check("login_ip", peer_ip(request))
    if not allowed:
        return too_many_requests(retry_after)
    body = await parse_json_body(request, _ACCOUNT_FIELDS)
    if body is None:
        return bad_request("email and password are required strings")
    email = subject_email(body["email"])
    password = body["password"]
    # The email counter runs on the normalized address; unknown emails count
    # under the same subject so limits do not reveal account existence.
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
    return await _start_web_session(request, user["id"], user["email"], status=200)


async def handle_logout(request: web.Request) -> web.Response:
    """POST /api/conductor/logout: invalidate the current session and expire the cookie."""
    reject = await ensure_no_request_fields(request)
    if reject is not None:
        return reject
    token = session_token(request)
    if not token:
        return unauthorized()
    user = await current_web_user(request)
    if user is None:
        return unauthorized()
    await request.app[KEY_STORE].delete_web_session(sha256_digest(token))
    response = web.Response(status=204)
    clear_session_cookie(response)
    return response


async def handle_me(request: web.Request) -> web.Response:
    """GET /api/conductor/me: the authenticated account (session cookie or iOS bearer)."""
    user = await current_web_or_bearer_user(request)
    if user is None:
        return unauthorized()
    return web.json_response({"user": {"id": user["id"], "email": user["email"]}}, status=200)


async def _start_web_session(
    request: web.Request, user_id: str, email: str, *, status: int
) -> web.Response:
    """Create the session row, build the user payload response, attach the cookie."""
    response = web.json_response({"user": {"id": user_id, "email": email}}, status=status)
    return await issue_web_session(request, user_id, response)
