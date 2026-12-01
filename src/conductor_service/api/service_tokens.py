"""Issue reverse-connection and service-specific client credentials."""

from __future__ import annotations

import uuid

from aiohttp import web

from conductor_service.access import KEY_DEVICE_LOCKS
from conductor_service.api.common import bearer_token
from conductor_service.errors import (
    bad_request,
    ensure_no_request_fields,
    not_found,
    parse_json_body,
    too_many_requests,
    unauthorized,
)
from conductor_service.ids import format_epoch, new_uuid, now_epoch, now_ts
from conductor_service.keys import KEY_PRESENCE, KEY_RATE_LIMITER, KEY_STORE
from conductor_service.security import (
    is_urlsafe_token_32,
    new_client_token,
    new_reverse_token,
    sha256_digest,
)

CLIENT_TOKEN_SECONDS = 60 * 60
_REVERSE_TOKEN_FIELDS = {"device_name": str, "registration_key": str}


async def handle_create_reverse_token(request: web.Request) -> web.Response:
    """POST /reverse-tokens: register a podium or replace its connection credential."""
    raw_pat = bearer_token(request)
    if not raw_pat:
        return _no_store(unauthorized())
    pat_hash = sha256_digest(raw_pat)
    store = request.app[KEY_STORE]
    user = await store.get_user_by_app_token(pat_hash, now_ts())
    if user is None:
        return _no_store(unauthorized())
    allowed, retry_after = await request.app[KEY_RATE_LIMITER].check("reverse_token_pat", raw_pat)
    if not allowed:
        return _no_store(too_many_requests(retry_after))
    body = await parse_json_body(request, _REVERSE_TOKEN_FIELDS)
    if body is None:
        return _no_store(bad_request("device_name and registration_key are required strings"))
    device_name = body["device_name"].strip()
    registration_key = body["registration_key"]
    if not 1 <= len(device_name) <= 80:
        return _no_store(bad_request("device_name must contain 1 to 80 characters"))
    if not is_urlsafe_token_32(registration_key):
        return _no_store(bad_request("registration_key must be a 32-byte base64url string"))

    registration_key_hash = sha256_digest(registration_key)
    existing = await store.get_device_by_registration_key_hash(registration_key_hash)
    lock_name = existing["id"] if existing is not None else f"registration:{registration_key}"
    reverse_token = new_reverse_token()
    async with request.app[KEY_DEVICE_LOCKS].hold(lock_name):
        result = await store.register_reverse_token(
            pat_hash=pat_hash,
            registration_key_hash=registration_key_hash,
            reverse_token_hash=sha256_digest(reverse_token),
            device_id=new_uuid(),
            service_id=new_uuid(),
            device_name=device_name,
            now=now_ts(),
        )
        if result.status == "invalid_pat":
            return _no_store(unauthorized())
        if result.status == "not_found":
            return _no_store(not_found("registration not found"))
        if result.status == "replaced":
            await request.app[KEY_PRESENCE].disconnect(result.service_id or "")

    return _no_store(
        web.json_response(
            {
                "device_id": result.device_id,
                "service_id": result.service_id,
                "reverse_token": reverse_token,
            },
            status=201 if result.status == "created" else 200,
        )
    )


async def handle_create_client_token(request: web.Request) -> web.Response:
    """POST /services/{service_id}/client-tokens: issue a one-hour service credential."""
    reject = await ensure_no_request_fields(request)
    if reject is not None:
        return _no_store(reject)
    service_id = request.match_info["service_id"]
    if not _is_uuid(service_id):
        return _no_store(bad_request("service_id must be a UUID"))
    raw_pat = bearer_token(request)
    if not raw_pat:
        return _no_store(unauthorized())
    pat_hash = sha256_digest(raw_pat)
    store = request.app[KEY_STORE]
    if await store.get_user_by_app_token(pat_hash, now_ts()) is None:
        return _no_store(unauthorized())
    allowed, retry_after = await request.app[KEY_RATE_LIMITER].check("client_token_pat", raw_pat)
    if not allowed:
        return _no_store(too_many_requests(retry_after))

    now = now_epoch()
    client_token = new_client_token()
    result = await store.create_client_token(
        pat_hash=pat_hash,
        service_id=service_id,
        token_hash=sha256_digest(client_token),
        now=format_epoch(now),
        requested_expires_at=format_epoch(now + CLIENT_TOKEN_SECONDS),
    )
    if result.status == "invalid_pat":
        return _no_store(unauthorized())
    if result.status == "not_found":
        return _no_store(not_found("service not found"))
    return _no_store(
        web.json_response(
            {
                "client_token": client_token,
                "service_id": service_id,
                "expires_at": result.expires_at,
            },
            status=201,
        )
    )


def _is_uuid(value: str) -> bool:
    try:
        return str(uuid.UUID(value)) == value.lower()
    except (ValueError, AttributeError):
        return False


def _no_store(response: web.Response) -> web.Response:
    response.headers["Cache-Control"] = "no-store"
    return response
