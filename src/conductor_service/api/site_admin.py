"""Site administration API for release automation.

The endpoints under ``/api/conductor/site-admin/v1`` register official
runtime images and update the dynamic default image configuration. Callers
authenticate with a site admin token created by the ``admin-token`` command;
tokens are independent of user accounts.

Usage example:
    register_site_admin_routes(app)
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

from aiohttp import web

from conductor_service.api.common import bearer_token
from conductor_service.api.enterprise import (
    _artifact_error,
    _canonical_uuid,
    _error,
    _image_json,
    _json_object,
    _pagination,
    _response,
)
from conductor_service.config import official_runtime_image_from_mapping
from conductor_service.enterprise_artifacts import ArtifactError
from conductor_service.errors import bad_request, unauthorized
from conductor_service.keys import KEY_DB, KEY_ENTERPRISE_ARTIFACTS
from conductor_service.site_admin import authenticate_admin_token

SITE_ADMIN_API_PREFIX = "/api/conductor/site-admin/v1"


async def _admin(request: web.Request) -> web.Response | None:
    """Authenticate the bearer site admin token; returns a rejection or None."""
    database = request.app[KEY_DB]
    record = await authenticate_admin_token(database, bearer_token(request), datetime.now(UTC))
    if record is None:
        return unauthorized()
    return None


async def _request_mapping(request: web.Request) -> dict[str, object] | None:
    """Parse a strict JSON object body without requiring a fixed field set."""
    try:
        body = await request.json(
            loads=lambda value: json.loads(
                value,
                parse_constant=lambda constant: (_ for _ in ()).throw(
                    ValueError(f"invalid JSON number {constant}")
                ),
            )
        )
    except Exception:
        return None
    return body if isinstance(body, dict) else None


async def handle_register_runtime_image(request: web.Request) -> web.Response:
    reject = await _admin(request)
    if reject is not None:
        return reject
    artifacts = request.app.get(KEY_ENTERPRISE_ARTIFACTS)
    if artifacts is None:
        return _error(503, "image_upload_unavailable", "runtime images are not configured")
    body = await _request_mapping(request)
    if body is None:
        return bad_request("the request body must be a JSON object")
    try:
        image = official_runtime_image_from_mapping(body, "request body")
    except ValueError as exc:
        return bad_request(str(exc))
    try:
        row, outcome = await artifacts.register_official_image(image, datetime.now(UTC))
    except ArtifactError as exc:
        return _artifact_error(exc)
    return _response(_image_json(row), 201 if outcome == "created" else 200)


async def handle_list_runtime_images(request: web.Request) -> web.Response:
    reject = await _admin(request)
    if reject is not None:
        return reject
    artifacts = request.app.get(KEY_ENTERPRISE_ARTIFACTS)
    if artifacts is None:
        return _error(503, "image_upload_unavailable", "runtime images are not configured")
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    rows, total = await artifacts.list_official_images(*pagination)
    return _response({"items": [_image_json(row) for row in rows], "total": total})


async def handle_set_default_image(request: web.Request) -> web.Response:
    reject = await _admin(request)
    if reject is not None:
        return reject
    artifacts = request.app.get(KEY_ENTERPRISE_ARTIFACTS)
    if artifacts is None:
        return _error(503, "image_upload_unavailable", "runtime images are not configured")
    body = await _json_object(request, {"image_id"}, {"image_id"})
    image_id = _canonical_uuid(body["image_id"]) if body is not None else None
    if image_id is None:
        return bad_request("image_id must be a UUID")
    try:
        await artifacts.set_default_image(image_id, datetime.now(UTC))
    except ArtifactError as exc:
        return _artifact_error(exc)
    return _response({"default_image_id": image_id})


def register_site_admin_routes(app: web.Application) -> None:
    router = app.router
    prefix = SITE_ADMIN_API_PREFIX
    router.add_post(f"{prefix}/runtime-images", handle_register_runtime_image)
    router.add_get(f"{prefix}/runtime-images", handle_list_runtime_images)
    router.add_put(f"{prefix}/runtime-config/default-image", handle_set_default_image)
