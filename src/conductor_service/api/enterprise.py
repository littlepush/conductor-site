"""Enterprise ownership, IAM, and LLM endpoint APIs."""

from __future__ import annotations

import json
import unicodedata
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from aiohttp import web

from conductor_service.api.common import (
    bearer_token,
    current_web_or_bearer_user,
)
from conductor_service.enterprise_artifacts import ArtifactError, EnterpriseArtifacts
from conductor_service.enterprise_resources import (
    EnterpriseResources,
    ResourceReconcileError,
    RuntimeResourceError,
)
from conductor_service.enterprise_security import (
    is_iam_credential_token,
    new_iam_credential_token,
)
from conductor_service.errors import bad_request, forbidden, not_found, unauthorized
from conductor_service.keys import (
    KEY_CONFIG,
    KEY_ENTERPRISE_ARTIFACTS,
    KEY_ENTERPRISE_RESOURCES,
    KEY_ENTERPRISE_STORE,
)
from conductor_service.security import sha256_digest

ENTERPRISE_API_PREFIX = "/api/conductor/enterprise/v1"
IAM_PERMISSIONS = frozenset(
    {
        "tasks:create",
        "tasks:read",
        "tasks:cancel",
        "tasks:answer",
        "config:read",
        "config:write",
    }
)


@dataclass(frozen=True)
class EnterpriseActor:
    kind: str
    id: str
    enterprise_id: str
    permissions: frozenset[str]


def _error(status: int, code: str, message: str) -> web.Response:
    response = web.json_response({"error": {"code": code, "message": message}}, status=status)
    response.headers["Cache-Control"] = "no-store"
    return response


def _response(value: object, status: int = 200) -> web.Response:
    response = web.json_response(value, status=status)
    response.headers["Cache-Control"] = "no-store"
    return response


def _canonical_uuid(value: str) -> str | None:
    try:
        return str(uuid.UUID(value))
    except (ValueError, AttributeError):
        return None


def _timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _enterprise_json(row) -> dict[str, object]:
    return {
        "id": str(row["id"]),
        "name": row["name"],
        "owner_user_id": row["owner_user_id"],
        "created_at": _timestamp(row["created_at"]),
    }


def _iam_account_json(row) -> dict[str, object]:
    return {
        "id": str(row["id"]),
        "enterprise_id": str(row["enterprise_id"]),
        "name": row["name"],
        "permissions": list(row["permissions"]),
        "enabled": row["enabled"],
        "created_at": _timestamp(row["created_at"]),
        "updated_at": _timestamp(row["updated_at"]),
    }


def _credential_json(row) -> dict[str, object]:
    return {
        "id": str(row["id"]),
        "iam_account_id": str(row["iam_account_id"]),
        "created_at": _timestamp(row["created_at"]),
        "expires_at": _timestamp(row["expires_at"]),
        "revoked_at": _timestamp(row["revoked_at"]) if row["revoked_at"] else None,
    }


def _endpoint_json(row) -> dict[str, object]:
    return {
        "id": str(row["id"]),
        "enterprise_id": str(row["enterprise_id"]),
        "name": row["name"],
        "provider": row["provider"],
        "auth_mode": row["auth_mode"],
        "protocol": row["protocol"],
        "base_url": row["base_url"],
        "models": list(row["models"]),
        "enabled": row["enabled"],
        "revision": row["revision"],
        "has_api_key": True,
        "created_at": _timestamp(row["created_at"]),
        "updated_at": _timestamp(row["updated_at"]),
    }


def _runtime_cluster_json(row) -> dict[str, object]:
    state_storage = row["state_storage"]
    if isinstance(state_storage, str):
        state_storage = json.loads(state_storage)
    return {
        "id": str(row["id"]),
        "enterprise_id": str(row["enterprise_id"]),
        "image_id": str(row["image_id"]),
        "replicas": row["replicas"],
        "desired_replicas": row["desired_replicas"],
        "max_baton_processes": row["max_baton_processes"],
        "shared_volume_id": str(row["shared_volume_id"]) if row["shared_volume_id"] else None,
        "state_storage": dict(state_storage),
        "state": row["state"],
        "failure_code": row["failure_code"],
        "created_at": _timestamp(row["created_at"]),
        "updated_at": _timestamp(row["updated_at"]),
    }


def _image_json(row) -> dict[str, object]:
    provider_versions = row["provider_versions"]
    if isinstance(provider_versions, str):
        provider_versions = json.loads(provider_versions)
    return {
        "id": str(row["id"]),
        "enterprise_id": str(row["enterprise_id"]) if row["enterprise_id"] else None,
        "base_image_id": str(row["base_image_id"]) if row["base_image_id"] else None,
        "name": row["name"],
        "reference": row["reference"],
        "architecture": row["architecture"],
        "runtime_contract_version": row["runtime_contract_version"],
        "podium_version": row["podium_version"],
        "baton_version": row["baton_version"],
        "provider_versions": dict(provider_versions),
        "enabled": row["enabled"],
        "created_at": _timestamp(row["created_at"]),
    }


def _upload_json(row) -> dict[str, object]:
    return {
        "id": str(row["id"]),
        "enterprise_id": str(row["enterprise_id"]),
        "name": row["name"],
        "repository": row["repository"],
        "state": row["state"],
        "expires_at": _timestamp(row["expires_at"]),
        "image_id": str(row["image_id"]) if row["image_id"] else None,
        "created_at": _timestamp(row["created_at"]),
    }


def _volume_json(row) -> dict[str, object]:
    return {
        "id": str(row["id"]),
        "enterprise_id": str(row["enterprise_id"]),
        "name": row["name"],
        "claim_name": row["claim_name"],
        "access_mode": row["access_mode"],
        "enabled": row["enabled"],
        "created_at": _timestamp(row["created_at"]),
    }


def _runtime_instance_json(row) -> dict[str, object]:
    return {
        "id": str(row["id"]),
        "cluster_id": str(row["cluster_id"]),
        "ordinal": row["ordinal"],
        "boot_id": str(row["boot_id"]) if row["boot_id"] else None,
        "admission_state": row["admission_state"],
        "state": row["state"],
        "failure_code": row["failure_code"],
        "max_baton_processes": row["max_baton_processes"],
        "reserved_turns": row["reserved_turns"],
        "live_baton_processes": row["observed_live_baton"],
        "spawn_reservations": row["observed_spawn_reservations"],
        "waiting_jobs": row["observed_waiting_jobs"],
        "bound_sessions": row["bound_sessions"],
        "observed_at": _timestamp(row["observed_at"]) if row["observed_at"] else None,
    }


def _scale_operation_json(row) -> dict[str, object]:
    error = None
    if row["error_code"] is not None:
        error = {"code": row["error_code"], "message": row["error_message"] or ""}
    return {
        "id": str(row["id"]),
        "enterprise_id": str(row["enterprise_id"]),
        "cluster_id": str(row["cluster_id"]),
        "from_replicas": row["from_replicas"],
        "target_replicas": row["target_replicas"],
        "state": row["state"],
        "retiring_instance_ids": [str(value) for value in row["retiring_instance_ids"]],
        "blocked_sessions": row.get("blocked_sessions", 0),
        "active_tasks": row.get("active_tasks", 0),
        "error": error,
        "created_at": _timestamp(row["created_at"]),
        "updated_at": _timestamp(row["updated_at"]),
    }


async def _json_object(
    request: web.Request, allowed: set[str], required: set[str]
) -> dict[str, object] | None:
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
    if not isinstance(body, dict) or not required <= body.keys() or not body.keys() <= allowed:
        return None
    return body


def _name(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip()
    if not 1 <= len(normalized) <= 80:
        return None
    return normalized


def _permissions(value: object) -> list[str] | None:
    if not isinstance(value, list) or not value:
        return None
    if any(not isinstance(item, str) or item not in IAM_PERMISSIONS for item in value):
        return None
    if len(set(value)) != len(value):
        return None
    return value


def _pagination(request: web.Request) -> tuple[int, int] | web.Response:
    try:
        limit = int(request.query.get("limit", "50"))
        offset = int(request.query.get("offset", "0"))
    except ValueError:
        return bad_request("limit and offset must be integers")
    if not 1 <= limit <= 100 or offset < 0:
        return bad_request("limit must be 1 to 100 and offset must be non-negative")
    return limit, offset


async def _owner(
    request: web.Request, enterprise_id: str
) -> tuple[EnterpriseActor | None, web.Response | None]:
    user = await current_web_or_bearer_user(request)
    if user is None:
        return None, unauthorized()
    store = request.app[KEY_ENTERPRISE_STORE]
    if not await store.is_enterprise_owner(enterprise_id, user["id"]):
        return None, not_found("enterprise not found")
    return EnterpriseActor("user", user["id"], enterprise_id, IAM_PERMISSIONS), None


async def _actor(
    request: web.Request, enterprise_id: str, required_permission: str | None
) -> tuple[EnterpriseActor | None, web.Response | None]:
    user = await current_web_or_bearer_user(request)
    store = request.app[KEY_ENTERPRISE_STORE]
    if user is not None:
        if not await store.is_enterprise_owner(enterprise_id, user["id"]):
            return None, not_found("enterprise not found")
        return EnterpriseActor("user", user["id"], enterprise_id, IAM_PERMISSIONS), None

    token = bearer_token(request)
    if token is None or not is_iam_credential_token(token):
        return None, unauthorized()
    credential = await store.authenticate_iam(sha256_digest(token), datetime.now(UTC))
    if credential is None:
        return None, unauthorized()
    if str(credential["enterprise_id"]) != enterprise_id:
        return None, not_found("enterprise not found")
    permissions = frozenset(credential["permissions"])
    if required_permission is not None and required_permission not in permissions:
        return None, forbidden("IAM account does not have the required permission")
    return (
        EnterpriseActor(
            "iam",
            str(credential["iam_account_id"]),
            enterprise_id,
            permissions,
        ),
        None,
    )


def _enterprise_id(request: web.Request) -> str | None:
    return _canonical_uuid(request.match_info["enterprise_id"])


async def handle_create_enterprise(request: web.Request) -> web.Response:
    user = await current_web_or_bearer_user(request)
    if user is None:
        return unauthorized()
    if user["id"] not in request.app[KEY_CONFIG].enterprise_provisioner_user_ids:
        return forbidden("enterprise provisioning is not allowed for this user")
    body = await _json_object(request, {"name", "owner_user_id"}, {"name", "owner_user_id"})
    if body is None:
        return bad_request("name and owner_user_id are required")
    name = _name(body["name"])
    owner_user_id = _canonical_uuid(
        body["owner_user_id"] if isinstance(body["owner_user_id"], str) else ""
    )
    store = request.app[KEY_ENTERPRISE_STORE]
    if name is None or owner_user_id is None:
        return bad_request("name must contain 1 to 80 characters and owner_user_id must be a UUID")
    if not await store.user_exists(owner_user_id):
        return not_found("owner user not found")
    row = await store.create_enterprise(str(uuid.uuid4()), name, owner_user_id, datetime.now(UTC))
    return _response(_enterprise_json(row), 201)


async def handle_list_enterprises(request: web.Request) -> web.Response:
    user = await current_web_or_bearer_user(request)
    if user is None:
        return unauthorized()
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    rows, total = await request.app[KEY_ENTERPRISE_STORE].list_enterprises_for_owner(
        user["id"], *pagination
    )
    return _response({"items": [_enterprise_json(row) for row in rows], "total": total})


async def handle_get_enterprise(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    if enterprise_id is None:
        return not_found("enterprise not found")
    _principal, reject = await _actor(request, enterprise_id, None)
    if reject is not None:
        return reject
    row = await request.app[KEY_ENTERPRISE_STORE].get_enterprise(enterprise_id)
    return not_found("enterprise not found") if row is None else _response(_enterprise_json(row))


async def handle_create_iam_account(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    if enterprise_id is None:
        return not_found("enterprise not found")
    _principal, reject = await _owner(request, enterprise_id)
    if reject is not None:
        return reject
    body = await _json_object(request, {"name", "permissions"}, {"name", "permissions"})
    if body is None:
        return bad_request("name and permissions are required")
    name = _name(body["name"])
    permissions = _permissions(body["permissions"])
    if name is None or permissions is None:
        return bad_request("name or permissions are invalid")
    row = await request.app[KEY_ENTERPRISE_STORE].create_iam_account(
        enterprise_id, str(uuid.uuid4()), name, permissions, datetime.now(UTC)
    )
    return _response(_iam_account_json(row), 201)


async def handle_list_iam_accounts(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    if enterprise_id is None:
        return not_found("enterprise not found")
    _principal, reject = await _owner(request, enterprise_id)
    if reject is not None:
        return reject
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    rows, total = await request.app[KEY_ENTERPRISE_STORE].list_iam_accounts(
        enterprise_id, *pagination
    )
    return _response({"items": [_iam_account_json(row) for row in rows], "total": total})


async def handle_update_iam_account(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    account_id = _canonical_uuid(request.match_info["iam_account_id"])
    if enterprise_id is None or account_id is None:
        return not_found("IAM account not found")
    _principal, reject = await _owner(request, enterprise_id)
    if reject is not None:
        return reject
    body = await _json_object(request, {"name", "permissions", "enabled"}, set())
    if body is None or not body:
        return bad_request("at least one IAM account field is required")
    name = _name(body["name"]) if "name" in body else None
    permissions = _permissions(body["permissions"]) if "permissions" in body else None
    enabled = body.get("enabled")
    if ("name" in body and name is None) or ("permissions" in body and permissions is None):
        return bad_request("name or permissions are invalid")
    if "enabled" in body and not isinstance(enabled, bool):
        return bad_request("enabled must be a boolean")
    row = await request.app[KEY_ENTERPRISE_STORE].update_iam_account(
        enterprise_id,
        account_id,
        name=name,
        permissions=permissions,
        enabled=enabled if isinstance(enabled, bool) else None,
        now=datetime.now(UTC),
    )
    return not_found("IAM account not found") if row is None else _response(_iam_account_json(row))


async def handle_create_iam_credential(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    account_id = _canonical_uuid(request.match_info["iam_account_id"])
    if enterprise_id is None or account_id is None:
        return not_found("IAM account not found")
    _principal, reject = await _owner(request, enterprise_id)
    if reject is not None:
        return reject
    body = await _json_object(request, {"ttl_seconds"}, set())
    if body is None:
        return bad_request("request body is invalid")
    ttl = body.get("ttl_seconds", 2_592_000)
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not 3_600 <= ttl <= 7_776_000:
        return bad_request("ttl_seconds must be an integer from 3600 to 7776000")
    credential_id = str(uuid.uuid4())
    token = new_iam_credential_token(credential_id)
    created_at = datetime.now(UTC)
    row = await request.app[KEY_ENTERPRISE_STORE].create_iam_credential(
        enterprise_id,
        credential_id,
        account_id,
        sha256_digest(token),
        created_at,
        created_at + timedelta(seconds=ttl),
    )
    if row is None:
        return not_found("IAM account not found")
    return _response({"credential": _credential_json(row), "token": token}, 201)


async def handle_list_iam_credentials(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    account_id = _canonical_uuid(request.match_info["iam_account_id"])
    if enterprise_id is None or account_id is None:
        return not_found("IAM account not found")
    _principal, reject = await _owner(request, enterprise_id)
    if reject is not None:
        return reject
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    result = await request.app[KEY_ENTERPRISE_STORE].list_iam_credentials(
        enterprise_id, account_id, *pagination
    )
    if result is None:
        return not_found("IAM account not found")
    rows, total = result
    return _response({"items": [_credential_json(row) for row in rows], "total": total})


async def handle_revoke_iam_credential(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    account_id = _canonical_uuid(request.match_info["iam_account_id"])
    credential_id = _canonical_uuid(request.match_info["credential_id"])
    if enterprise_id is None or account_id is None or credential_id is None:
        return not_found("credential not found")
    _principal, reject = await _owner(request, enterprise_id)
    if reject is not None:
        return reject
    found = await request.app[KEY_ENTERPRISE_STORE].revoke_iam_credential(
        enterprise_id, account_id, credential_id, datetime.now(UTC)
    )
    if not found:
        return not_found("credential not found")
    return web.Response(status=204, headers={"Cache-Control": "no-store"})


def _models(value: object) -> list[str] | None:
    if not isinstance(value, list) or not 1 <= len(value) <= 100:
        return None
    if any(
        not isinstance(model, str)
        or not 1 <= len(model) <= 200
        or any(unicodedata.category(character) == "Cc" for character in model)
        for model in value
    ):
        return None
    if len(set(value)) != len(value):
        return None
    return value


def _base_url(value: object) -> str | None:
    if (
        not isinstance(value, str)
        or len(value) > 2048
        or any(character.isspace() for character in value)
    ):
        return None
    try:
        parts = urlsplit(value)
        _ = parts.port
    except ValueError:
        return None
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
        or "?" in value
        or "#" in value
    ):
        return None
    return value.rstrip("/")


def _api_key(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    return value if 1 <= len(value.encode("utf-8")) <= 8192 else None


async def handle_create_endpoint(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    if enterprise_id is None:
        return not_found("enterprise not found")
    _principal, reject = await _actor(request, enterprise_id, "config:write")
    if reject is not None:
        return reject
    store = request.app[KEY_ENTERPRISE_STORE]
    if not store.endpoint_encryption_available:
        return _error(503, "unavailable", "endpoint encryption is not configured")
    required = {"name", "provider", "auth_mode", "protocol", "base_url", "models", "api_key"}
    body = await _json_object(request, required | {"enabled"}, required)
    if body is None:
        return bad_request("endpoint request fields are invalid")
    if body["auth_mode"] != "token":
        return _error(400, "unsupported_auth_mode", "only token authentication is supported")
    name = _name(body["name"])
    provider = body["provider"]
    protocol = body["protocol"]
    base_url = _base_url(body["base_url"])
    models = _models(body["models"])
    api_key = _api_key(body["api_key"])
    enabled = body.get("enabled", True)
    if (
        name is None
        or provider not in ("codex", "opencode")
        or protocol not in ("openai_responses", "openai_chat")
        or (provider == "codex" and protocol != "openai_responses")
        or base_url is None
        or models is None
        or api_key is None
        or not isinstance(enabled, bool)
    ):
        return bad_request("endpoint request fields are invalid")
    row = await store.create_endpoint(
        enterprise_id,
        str(uuid.uuid4()),
        name=name,
        provider=provider,
        protocol=protocol,
        base_url=base_url,
        models=models,
        api_key=api_key,
        enabled=enabled,
        now=datetime.now(UTC),
    )
    return _response(_endpoint_json(row), 201)


async def handle_list_endpoints(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    if enterprise_id is None:
        return not_found("enterprise not found")
    _principal, reject = await _actor(request, enterprise_id, "config:read")
    if reject is not None:
        return reject
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    rows, total = await request.app[KEY_ENTERPRISE_STORE].list_endpoints(enterprise_id, *pagination)
    return _response({"items": [_endpoint_json(row) for row in rows], "total": total})


async def handle_get_endpoint(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    endpoint_id = _canonical_uuid(request.match_info["endpoint_id"])
    if enterprise_id is None or endpoint_id is None:
        return not_found("endpoint not found")
    _principal, reject = await _actor(request, enterprise_id, "config:read")
    if reject is not None:
        return reject
    row = await request.app[KEY_ENTERPRISE_STORE].get_endpoint(enterprise_id, endpoint_id)
    return not_found("endpoint not found") if row is None else _response(_endpoint_json(row))


def _if_match_revision(request: web.Request) -> int | web.Response:
    value = request.headers.get("If-Match")
    if value is None:
        return _error(428, "precondition_required", "If-Match is required")
    if len(value) < 3 or value[0] != '"' or value[-1] != '"' or not value[1:-1].isdigit():
        return bad_request("If-Match must contain a quoted endpoint revision")
    revision = int(value[1:-1])
    return revision if revision > 0 else bad_request("If-Match revision must be positive")


async def handle_update_endpoint(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    endpoint_id = _canonical_uuid(request.match_info["endpoint_id"])
    if enterprise_id is None or endpoint_id is None:
        return not_found("endpoint not found")
    _principal, reject = await _actor(request, enterprise_id, "config:write")
    if reject is not None:
        return reject
    revision = _if_match_revision(request)
    if isinstance(revision, web.Response):
        return revision
    body = await _json_object(request, {"name", "base_url", "models", "api_key", "enabled"}, set())
    if body is None or not body:
        return bad_request("at least one endpoint field is required")
    changes: dict[str, object] = {}
    if "name" in body:
        name = _name(body["name"])
        if name is None:
            return bad_request("endpoint name is invalid")
        changes["name"] = name
    if "base_url" in body:
        base_url = _base_url(body["base_url"])
        if base_url is None:
            return bad_request("base_url is invalid")
        changes["base_url"] = base_url
    if "models" in body:
        models = _models(body["models"])
        if models is None:
            return bad_request("models are invalid")
        changes["models"] = models
    if "api_key" in body:
        api_key = _api_key(body["api_key"])
        if api_key is None:
            return bad_request("api_key is invalid")
        changes["api_key"] = api_key
    if "enabled" in body:
        if not isinstance(body["enabled"], bool):
            return bad_request("enabled must be a boolean")
        changes["enabled"] = body["enabled"]
    status, row = await request.app[KEY_ENTERPRISE_STORE].update_endpoint(
        enterprise_id, endpoint_id, revision, changes, datetime.now(UTC)
    )
    if status == "not_found":
        return not_found("endpoint not found")
    if status == "revision_mismatch":
        return _error(412, "precondition_failed", "endpoint revision does not match")
    assert row is not None
    return _response(_endpoint_json(row))


def _artifacts(request: web.Request) -> EnterpriseArtifacts | None:
    return request.app.get(KEY_ENTERPRISE_ARTIFACTS)


def _artifact_error(error: ArtifactError) -> web.Response:
    return _error(error.status, error.code, str(error))


async def handle_create_image_upload(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    if enterprise_id is None:
        return not_found("enterprise not found")
    _principal, reject = await _actor(request, enterprise_id, "config:write")
    if reject is not None:
        return reject
    artifacts = _artifacts(request)
    if artifacts is None:
        return _error(503, "image_upload_unavailable", "runtime images are not configured")
    body = await _json_object(request, {"name"}, {"name"})
    name = _name(body["name"]) if body is not None else None
    if name is None:
        return bad_request("image upload name is invalid")
    try:
        upload, credentials = await artifacts.create_upload(enterprise_id, name, datetime.now(UTC))
    except ArtifactError as exc:
        return _artifact_error(exc)
    return _response(
        {
            "upload": _upload_json(upload),
            "registry_url": credentials.registry_url,
            "repository": upload["repository"],
            "username": credentials.username,
            "password": credentials.password,
        },
        201,
    )


async def handle_get_image_upload(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    upload_id = _canonical_uuid(request.match_info["upload_id"])
    if enterprise_id is None or upload_id is None:
        return not_found("image upload not found")
    _principal, reject = await _actor(request, enterprise_id, "config:read")
    if reject is not None:
        return reject
    artifacts = _artifacts(request)
    if artifacts is None:
        return _error(503, "image_upload_unavailable", "runtime images are not configured")
    row = await artifacts.get_upload(enterprise_id, upload_id, datetime.now(UTC))
    return not_found("image upload not found") if row is None else _response(_upload_json(row))


async def handle_complete_image_upload(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    upload_id = _canonical_uuid(request.match_info["upload_id"])
    if enterprise_id is None or upload_id is None:
        return not_found("image upload not found")
    _principal, reject = await _actor(request, enterprise_id, "config:write")
    if reject is not None:
        return reject
    artifacts = _artifacts(request)
    if artifacts is None:
        return _error(503, "image_upload_unavailable", "runtime images are not configured")
    body = await _json_object(
        request,
        {"digest", "architecture", "base_image_id"},
        {"digest", "architecture", "base_image_id"},
    )
    if body is None:
        return bad_request("digest, architecture, and base_image_id are required")
    digest = body["digest"]
    architecture = body["architecture"]
    base_image_id = (
        _canonical_uuid(body["base_image_id"]) if isinstance(body["base_image_id"], str) else None
    )
    if not artifacts.valid_digest(digest):
        return bad_request("digest must be a lowercase sha256 digest")
    if architecture not in {"amd64", "arm64"}:
        return bad_request("architecture must be amd64 or arm64")
    if base_image_id is None:
        return bad_request("base_image_id must be a UUID")
    try:
        image, created = await artifacts.complete_upload(
            enterprise_id,
            upload_id,
            str(digest),
            str(architecture),
            base_image_id,
            datetime.now(UTC),
        )
    except ArtifactError as exc:
        return _artifact_error(exc)
    return _response(_image_json(image), 201 if created else 200)


async def handle_list_images(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    if enterprise_id is None:
        return not_found("enterprise not found")
    _principal, reject = await _actor(request, enterprise_id, "config:read")
    if reject is not None:
        return reject
    artifacts = _artifacts(request)
    if artifacts is None:
        return _error(503, "image_upload_unavailable", "runtime images are not configured")
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    rows, total = await artifacts.list_images(enterprise_id, *pagination)
    return _response({"items": [_image_json(row) for row in rows], "total": total})


async def handle_update_image(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    image_id = _canonical_uuid(request.match_info["image_id"])
    if enterprise_id is None or image_id is None:
        return not_found("image not found")
    _principal, reject = await _actor(request, enterprise_id, "config:write")
    if reject is not None:
        return reject
    artifacts = _artifacts(request)
    if artifacts is None:
        return _error(503, "image_upload_unavailable", "runtime images are not configured")
    body = await _json_object(request, {"enabled"}, {"enabled"})
    if body is None or not isinstance(body["enabled"], bool):
        return bad_request("enabled must be a boolean")
    try:
        row = await artifacts.update_image(enterprise_id, image_id, body["enabled"])
    except ArtifactError as exc:
        return _artifact_error(exc)
    return _response(_image_json(row))


async def handle_create_volume(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    if enterprise_id is None:
        return not_found("enterprise not found")
    _principal, reject = await _actor(request, enterprise_id, "config:write")
    if reject is not None:
        return reject
    artifacts = _artifacts(request)
    if artifacts is None:
        return _error(503, "resource_reconcile_unavailable", "runtime resources are not configured")
    body = await _json_object(request, {"name", "claim_name"}, {"name", "claim_name"})
    name = _name(body["name"]) if body is not None else None
    claim_name = body["claim_name"] if body is not None else None
    if name is None or not artifacts.valid_claim_name(claim_name):
        return bad_request("volume name or claim_name is invalid")
    try:
        row = await artifacts.register_volume(
            enterprise_id, name, str(claim_name), datetime.now(UTC)
        )
    except ArtifactError as exc:
        return _artifact_error(exc)
    except ResourceReconcileError as exc:
        status = 409 if exc.permanent else 503
        return _error(status, exc.code, str(exc))
    return _response(_volume_json(row), 201)


async def handle_list_volumes(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    if enterprise_id is None:
        return not_found("enterprise not found")
    _principal, reject = await _actor(request, enterprise_id, "config:read")
    if reject is not None:
        return reject
    artifacts = _artifacts(request)
    if artifacts is None:
        return _error(503, "resource_reconcile_unavailable", "runtime resources are not configured")
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    rows, total = await artifacts.list_volumes(enterprise_id, *pagination)
    return _response({"items": [_volume_json(row) for row in rows], "total": total})


async def handle_update_volume(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    volume_id = _canonical_uuid(request.match_info["volume_id"])
    if enterprise_id is None or volume_id is None:
        return not_found("volume not found")
    _principal, reject = await _actor(request, enterprise_id, "config:write")
    if reject is not None:
        return reject
    artifacts = _artifacts(request)
    if artifacts is None:
        return _error(503, "resource_reconcile_unavailable", "runtime resources are not configured")
    body = await _json_object(request, {"enabled"}, {"enabled"})
    if body is None or not isinstance(body["enabled"], bool):
        return bad_request("enabled must be a boolean")
    try:
        row = await artifacts.update_volume(enterprise_id, volume_id, body["enabled"])
    except ArtifactError as exc:
        return _artifact_error(exc)
    return _response(_volume_json(row))


def _runtime_resources(request: web.Request) -> EnterpriseResources | None:
    return request.app.get(KEY_ENTERPRISE_RESOURCES)


def _resource_error(error: RuntimeResourceError) -> web.Response:
    status = 404 if error.code.endswith("_not_found") else 409
    return _error(status, error.code, str(error))


async def handle_create_runtime_cluster(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    if enterprise_id is None:
        return not_found("enterprise not found")
    _principal, reject = await _actor(request, enterprise_id, "config:write")
    if reject is not None:
        return reject
    resources = _runtime_resources(request)
    if resources is None:
        return _error(503, "resource_reconcile_unavailable", "runtime resources are not configured")
    body = await _json_object(
        request,
        {"image_id", "replicas", "max_baton_processes", "shared_volume_id"},
        set(),
    )
    if body is None:
        return bad_request("runtime cluster request fields are invalid")
    replicas = body.get("replicas", 5)
    maximum = body.get("max_baton_processes", 10)
    if (
        isinstance(replicas, bool)
        or not isinstance(replicas, int)
        or not 1 <= replicas <= 100
        or isinstance(maximum, bool)
        or not isinstance(maximum, int)
        or not 1 <= maximum <= 100
    ):
        return bad_request("replicas and max_baton_processes must be integers from 1 to 100")
    image_id = body.get("image_id")
    shared_volume_id = body.get("shared_volume_id")
    if image_id is not None and (
        not isinstance(image_id, str) or _canonical_uuid(image_id) is None
    ):
        return bad_request("image_id must be a UUID")
    if shared_volume_id is not None and (
        not isinstance(shared_volume_id, str) or _canonical_uuid(shared_volume_id) is None
    ):
        return bad_request("shared_volume_id must be a UUID")
    try:
        row = await resources.create_cluster(
            enterprise_id=enterprise_id,
            image_id=image_id,
            replicas=replicas,
            max_baton_processes=maximum,
            shared_volume_id=shared_volume_id,
            now=datetime.now(UTC),
        )
    except RuntimeResourceError as exc:
        return _resource_error(exc)
    return _response(_runtime_cluster_json(row), 201)


async def handle_get_runtime_cluster(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    if enterprise_id is None:
        return not_found("runtime cluster not found")
    _principal, reject = await _actor(request, enterprise_id, "config:read")
    if reject is not None:
        return reject
    resources = _runtime_resources(request)
    if resources is None:
        return _error(503, "resource_reconcile_unavailable", "runtime resources are not configured")
    row = await resources.get_cluster(enterprise_id)
    return (
        not_found("runtime cluster not found")
        if row is None
        else _response(_runtime_cluster_json(row))
    )


async def handle_list_runtime_instances(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    if enterprise_id is None:
        return not_found("runtime cluster not found")
    _principal, reject = await _actor(request, enterprise_id, "config:read")
    if reject is not None:
        return reject
    resources = _runtime_resources(request)
    if resources is None:
        return _error(503, "resource_reconcile_unavailable", "runtime resources are not configured")
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    if await resources.get_cluster(enterprise_id) is None:
        return not_found("runtime cluster not found")
    rows, total = await resources.list_instances(enterprise_id, *pagination)
    return _response({"items": [_runtime_instance_json(row) for row in rows], "total": total})


async def handle_scale_runtime_cluster(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    if enterprise_id is None:
        return not_found("runtime cluster not found")
    _principal, reject = await _actor(request, enterprise_id, "config:write")
    if reject is not None:
        return reject
    resources = _runtime_resources(request)
    if resources is None:
        return _error(503, "resource_reconcile_unavailable", "runtime resources are not configured")
    request_key = request.headers.get("Idempotency-Key", "")
    if not 1 <= len(request_key) <= 255:
        return bad_request("Idempotency-Key is required and must contain 1 to 255 characters")
    body = await _json_object(request, {"replicas"}, {"replicas"})
    if body is None:
        return bad_request("replicas is required")
    replicas = body["replicas"]
    if isinstance(replicas, bool) or not isinstance(replicas, int) or not 1 <= replicas <= 100:
        return bad_request("replicas must be an integer from 1 to 100")
    try:
        row, completed = await resources.request_scale(
            enterprise_id=enterprise_id,
            replicas=replicas,
            request_key=request_key,
            now=datetime.now(UTC),
        )
    except RuntimeResourceError as exc:
        return _resource_error(exc)
    stored = await resources.get_scale_operation(enterprise_id, str(row["id"]))
    assert stored is not None
    return _response(_scale_operation_json(stored), 200 if completed else 202)


async def handle_get_scale_operation(request: web.Request) -> web.Response:
    enterprise_id = _enterprise_id(request)
    operation_id = _canonical_uuid(request.match_info["operation_id"])
    if enterprise_id is None or operation_id is None:
        return not_found("scale operation not found")
    _principal, reject = await _actor(request, enterprise_id, "config:read")
    if reject is not None:
        return reject
    resources = _runtime_resources(request)
    if resources is None:
        return _error(503, "resource_reconcile_unavailable", "runtime resources are not configured")
    row = await resources.get_scale_operation(enterprise_id, operation_id)
    return (
        not_found("scale operation not found")
        if row is None
        else _response(_scale_operation_json(row))
    )


def register_enterprise_routes(app: web.Application) -> None:
    router = app.router
    prefix = ENTERPRISE_API_PREFIX
    router.add_post(f"{prefix}/enterprises", handle_create_enterprise)
    router.add_get(f"{prefix}/enterprises", handle_list_enterprises)
    router.add_get(f"{prefix}/enterprises/{{enterprise_id}}", handle_get_enterprise)
    router.add_post(
        f"{prefix}/enterprises/{{enterprise_id}}/iam-accounts", handle_create_iam_account
    )
    router.add_get(f"{prefix}/enterprises/{{enterprise_id}}/iam-accounts", handle_list_iam_accounts)
    router.add_patch(
        f"{prefix}/enterprises/{{enterprise_id}}/iam-accounts/{{iam_account_id}}",
        handle_update_iam_account,
    )
    credential_path = (
        f"{prefix}/enterprises/{{enterprise_id}}/iam-accounts/{{iam_account_id}}/credentials"
    )
    router.add_post(credential_path, handle_create_iam_credential)
    router.add_get(credential_path, handle_list_iam_credentials)
    router.add_delete(f"{credential_path}/{{credential_id}}", handle_revoke_iam_credential)
    endpoint_path = f"{prefix}/enterprises/{{enterprise_id}}/llm-endpoints"
    router.add_post(endpoint_path, handle_create_endpoint)
    router.add_get(endpoint_path, handle_list_endpoints)
    router.add_get(f"{endpoint_path}/{{endpoint_id}}", handle_get_endpoint)
    router.add_patch(f"{endpoint_path}/{{endpoint_id}}", handle_update_endpoint)
    upload_path = f"{prefix}/enterprises/{{enterprise_id}}/image-uploads"
    router.add_post(upload_path, handle_create_image_upload)
    router.add_get(f"{upload_path}/{{upload_id}}", handle_get_image_upload)
    router.add_post(f"{upload_path}/{{upload_id}}/complete", handle_complete_image_upload)
    image_path = f"{prefix}/enterprises/{{enterprise_id}}/images"
    router.add_get(image_path, handle_list_images)
    router.add_patch(f"{image_path}/{{image_id}}", handle_update_image)
    volume_path = f"{prefix}/enterprises/{{enterprise_id}}/volumes"
    router.add_post(volume_path, handle_create_volume)
    router.add_get(volume_path, handle_list_volumes)
    router.add_patch(f"{volume_path}/{{volume_id}}", handle_update_volume)
    cluster_path = f"{prefix}/enterprises/{{enterprise_id}}/runtime-cluster"
    router.add_post(cluster_path, handle_create_runtime_cluster)
    router.add_get(cluster_path, handle_get_runtime_cluster)
    router.add_get(f"{cluster_path}/instances", handle_list_runtime_instances)
    router.add_post(f"{cluster_path}/scale", handle_scale_runtime_cluster)
    router.add_get(f"{cluster_path}/scale-operations/{{operation_id}}", handle_get_scale_operation)
