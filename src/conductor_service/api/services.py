"""Service listing and device removal APIs (design doc §4, §5, §6).

``GET /services`` answers the signed-in account (session cookie or PAT
bearer) with that account's services only — other accounts' services are
invisible, unknown ids answer 404. Online status comes from the live
connection registry, never from a stored flag. ``DELETE /devices/{id}``
accepts the account cookie or the device's own token; the device row and its
service row go away in one transaction (FK cascade) and the live connection,
if any, is closed immediately.

Usage examples (HTTP):
    GET    /api/conductor/services                (cookie or PAT) -> 200
    DELETE /api/conductor/devices/{device_id}     (cookie or reverse token) -> 204
"""

from __future__ import annotations

import uuid

from aiohttp import web

from conductor_service.access import KEY_CLIENT_FLOWS, KEY_DEVICE_LOCKS
from conductor_service.api.common import (
    bearer_reverse_device,
    current_web_or_bearer_user,
    current_web_user,
    service_urls,
)
from conductor_service.errors import bad_request, ensure_no_request_fields, not_found, unauthorized
from conductor_service.keys import KEY_CONFIG, KEY_PRESENCE, KEY_STORE


async def handle_list_services(request: web.Request) -> web.Response:
    """GET /api/conductor/services: the account's services with their live status."""
    user = await current_web_or_bearer_user(request)
    if user is None:
        return unauthorized()
    config = request.app[KEY_CONFIG]
    presence = request.app[KEY_PRESENCE]
    items = []
    for row in await request.app[KEY_STORE].list_services_for_user(user["id"]):
        web_url, app_base_url = service_urls(config, row["id"])
        items.append(
            {
                "id": row["id"],
                "device_id": row["device_id"],
                "name": row["name"],
                "online": presence.is_online(row["id"]),
                "last_seen_at": row["last_seen_at"],
                "web_url": web_url,
                "app_base_url": app_base_url,
            }
        )
    return web.json_response({"items": items}, status=200)


async def handle_delete_device(request: web.Request) -> web.Response:
    """DELETE /api/conductor/devices/{device_id}: remove the device and its service."""
    reject = await ensure_no_request_fields(request)
    if reject is not None:
        return reject
    device_id = request.match_info["device_id"]
    try:
        if str(uuid.UUID(device_id)) != device_id.lower():
            raise ValueError
    except (ValueError, AttributeError):
        return bad_request("device_id must be a UUID")
    store = request.app[KEY_STORE]

    web_user = await current_web_user(request)
    if web_user is not None:
        device = await store.get_device(device_id)
        if device is None or device["user_id"] != web_user["id"]:
            # Other accounts' devices are indistinguishable from unknown ones.
            return not_found("device not found")
    else:
        device = await bearer_reverse_device(request)
        if device is None:
            return unauthorized()
        if device["id"] != device_id:
            return not_found("device not found")

    async with request.app[KEY_DEVICE_LOCKS].hold(device_id):
        current = await store.get_device(device_id)
        if current is None:
            return not_found("device not found")
        if web_user is not None:
            if current["user_id"] != web_user["id"]:
                return not_found("device not found")
        else:
            reverse_device = await bearer_reverse_device(request)
            if reverse_device is None:
                return unauthorized()
            if reverse_device["id"] != device_id:
                return not_found("device not found")
        service_id = await store.delete_device(device_id)
        if service_id is not None:
            await request.app[KEY_CLIENT_FLOWS].disconnect_service(service_id)
            await request.app[KEY_PRESENCE].disconnect(service_id)
    return web.Response(status=204)
