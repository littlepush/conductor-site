"""Podium browser authorization APIs (design doc §4, §6).

Flow: podium asks for an authorization code pair (``device_create_ip``), the
user opens ``verification_url`` in a signed-in browser, the confirmation page
reads the device name via the user code (``device_info_ip``), approving moves
the code from pending to approved (``device_approve_user``), and podium polls
by device code (``device_poll_code`` / ``device_poll_ip``). The first
approved poll consumes the code and creates a personal access token in one
transaction; the raw token exists only in that response.

Usage examples (HTTP):
    POST /api/conductor/device-codes            {"device_name": "..."} -> 201
    GET  /api/conductor/device-codes/{user_code} (cookie)                -> 200
    POST /api/conductor/device-codes/approve    {"user_code": "..."}    -> 204
    POST /api/conductor/device-codes/poll       {"device_code": "..."}  -> 200
"""

from __future__ import annotations

from aiohttp import web

from conductor_service.api.common import current_web_user, peer_ip
from conductor_service.api.tokens import APP_TOKEN_DAYS
from conductor_service.errors import (
    bad_request,
    conflict,
    not_found,
    parse_json_body,
    too_many_requests,
    unauthorized,
)
from conductor_service.ids import SECONDS_PER_DAY, format_epoch, now_epoch, now_ts
from conductor_service.keys import KEY_CONFIG, KEY_RATE_LIMITER, KEY_STORE
from conductor_service.security import (
    new_app_token,
    new_device_code,
    new_user_code,
    sha256_digest,
)
from conductor_service.validation import is_valid_name

DEVICE_CODE_MINUTES = 5
POLL_INTERVAL_SECONDS = 3
_APPROVE_UNKNOWN_MESSAGE = "unknown or expired device code"
_POLL_UNKNOWN_MESSAGE = "device code expired or unknown"


async def handle_create_device_code(request: web.Request) -> web.Response:
    """POST /api/conductor/device-codes: register a pending authorization request."""
    limiter = request.app[KEY_RATE_LIMITER]
    allowed, retry_after = await limiter.check("device_create_ip", peer_ip(request))
    if not allowed:
        return too_many_requests(retry_after)
    body = await parse_json_body(request, {"device_name": str})
    if body is None:
        return bad_request("device_name is required")
    device_name = body["device_name"]
    if not is_valid_name(device_name):
        return bad_request("device_name must be 1 to 80 characters")
    device_code = new_device_code()
    user_code = new_user_code()
    expires_at = format_epoch(now_epoch() + DEVICE_CODE_MINUTES * 60)
    await request.app[KEY_STORE].create_device_code(
        code_hash=sha256_digest(device_code),
        user_code_hash=sha256_digest(user_code),
        device_name=device_name,
        created_at=now_ts(),
        expires_at=expires_at,
    )
    config = request.app[KEY_CONFIG]
    response = web.json_response(
        {
            "device_code": device_code,
            "user_code": user_code,
            "verification_url": f"{config.public_url}/activate?code={user_code}",
            "expires_at": expires_at,
            "interval_seconds": POLL_INTERVAL_SECONDS,
        },
        status=201,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


async def handle_device_code_info(request: web.Request) -> web.Response:
    """GET /api/conductor/device-codes/{user_code}: the confirmation-page read (cookie protected)."""
    limiter = request.app[KEY_RATE_LIMITER]
    allowed, retry_after = await limiter.check("device_info_ip", peer_ip(request))
    if not allowed:
        return too_many_requests(retry_after)
    user = await current_web_user(request)
    if user is None:
        return unauthorized()
    user_code = request.match_info["user_code"]
    code = await request.app[KEY_STORE].get_pending_device_code(sha256_digest(user_code), now_ts())
    if code is None:
        return not_found("device code not found or expired")
    return web.json_response(
        {"device_name": code["device_name"], "expires_at": code["expires_at"]}, status=200
    )


async def handle_approve_device_code(request: web.Request) -> web.Response:
    """POST /api/conductor/device-codes/approve: move a pending code to approved."""
    user = await current_web_user(request)
    if user is None:
        return unauthorized()
    limiter = request.app[KEY_RATE_LIMITER]
    allowed, retry_after = await limiter.check("device_approve_user", user["id"])
    if not allowed:
        return too_many_requests(retry_after)
    body = await parse_json_body(request, {"user_code": str})
    if body is None:
        return bad_request("user_code is required")
    outcome = await request.app[KEY_STORE].approve_device_code(
        sha256_digest(body["user_code"]), user["id"], now_ts()
    )
    if outcome == "used":
        return conflict("device code was already used")
    if outcome != "ok":
        return bad_request(_APPROVE_UNKNOWN_MESSAGE)
    return web.Response(status=204)


async def handle_poll_device_code(request: web.Request) -> web.Response:
    """POST /api/conductor/device-codes/poll: pending status, or the one-time approval payload."""
    limiter = request.app[KEY_RATE_LIMITER]
    allowed, retry_after = await limiter.check("device_poll_ip", peer_ip(request))
    if not allowed:
        return too_many_requests(retry_after)
    body = await parse_json_body(request, {"device_code": str})
    if body is None:
        return bad_request("device_code is required")
    device_code = body["device_code"]
    allowed, retry_after = await limiter.check("device_poll_code", device_code)
    if not allowed:
        return too_many_requests(retry_after)
    store = request.app[KEY_STORE]
    now = now_ts()
    code = await store.get_device_code(sha256_digest(device_code), now)
    if code is None:
        return not_found(_POLL_UNKNOWN_MESSAGE)
    if code["status"] != "approved":
        return web.json_response({"status": "pending"}, status=200)
    token = new_app_token()
    expires_at = format_epoch(now_epoch() + APP_TOKEN_DAYS * SECONDS_PER_DAY)
    consumed = await store.consume_device_code(
        code_hash=sha256_digest(device_code),
        now=now,
        token_hash=sha256_digest(token),
        token_expires_at=expires_at,
    )
    if consumed is None:
        # The code expired or lost its approved state between the read and
        # the transaction; the authorization has to be started again.
        return not_found(_POLL_UNKNOWN_MESSAGE)
    response = web.json_response(
        {
            "status": "approved",
            "token": token,
            "expires_at": expires_at,
            "user": {"id": consumed.user_id, "email": consumed.email},
        },
        status=200,
    )
    response.headers["Cache-Control"] = "no-store"
    return response
