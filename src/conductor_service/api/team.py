"""Team ownership, IAM, and LLM endpoint APIs."""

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
from conductor_service.errors import bad_request, forbidden, not_found, unauthorized
from conductor_service.keys import (
    KEY_CONFIG,
    KEY_TEAM_ARTIFACTS,
    KEY_TEAM_RESOURCES,
    KEY_TEAM_STORE,
    KEY_TEAM_TASKS,
)
from conductor_service.security import sha256_digest
from conductor_service.team_artifacts import ArtifactError, TeamArtifacts
from conductor_service.team_resources import (
    ResourceReconcileError,
    RuntimeResourceError,
    TeamResources,
)
from conductor_service.team_security import (
    is_iam_credential_token,
    new_iam_credential_token,
)
from conductor_service.team_store import canonical_request_hash
from conductor_service.team_tasks import (
    TASK_STATES,
    TERMINAL_TASK_STATES,
    TaskView,
    TeamTaskError,
    task_observation,
)

TEAM_API_PREFIX = "/api/conductor/team/v1"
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
MEMBER_PERMISSIONS = frozenset(
    {"tasks:create", "tasks:read", "tasks:cancel", "tasks:answer", "config:read"}
)


@dataclass(frozen=True)
class TeamActor:
    kind: str
    id: str
    team_id: str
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


def _team_json(row) -> dict[str, object]:
    value: dict[str, object] = {
        "id": str(row["id"]),
        "name": row["name"],
        "created_at": _timestamp(row["created_at"]),
    }
    if "role" in row:
        value["role"] = row["role"]
    return value


def _iam_account_json(row) -> dict[str, object]:
    return {
        "id": str(row["id"]),
        "team_id": str(row["team_id"]),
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
        "team_id": str(row["team_id"]),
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
        "team_id": str(row["team_id"]),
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
        "team_id": str(row["team_id"]) if row["team_id"] else None,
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
        "team_id": str(row["team_id"]),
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
        "team_id": str(row["team_id"]),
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


def _podium_descriptor_json(request: web.Request, row) -> dict[str, object]:
    team_id = str(row["team_id"])
    instance_id = str(row["id"])
    proxy_base = f"{request.app[KEY_CONFIG].public_url.rstrip('/')}/p/{instance_id}"
    gateway_base = (
        f"{request.app[KEY_CONFIG].public_url.rstrip('/')}{TEAM_API_PREFIX}/teams/{team_id}"
    )
    return {
        "team_id": team_id,
        "instance_id": instance_id,
        "proxy_target_id": instance_id,
        "web_url": f"{proxy_base}/web/",
        "app_base_url": proxy_base,
        "task_gateway_base": gateway_base,
        "state": row["state"],
        "admission_state": row["admission_state"],
        "boot_id": str(row["boot_id"]) if row["boot_id"] else None,
    }


def _scale_operation_json(row) -> dict[str, object]:
    error = None
    if row["error_code"] is not None:
        error = {"code": row["error_code"], "message": row["error_message"] or ""}
    return {
        "id": str(row["id"]),
        "team_id": str(row["team_id"]),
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


def _upgrade_operation_json(row) -> dict[str, object]:
    error = None
    if row["error_code"] is not None:
        error = {"code": row["error_code"], "message": row["error_message"] or ""}
    return {
        "id": str(row["id"]),
        "team_id": str(row["team_id"]),
        "cluster_id": str(row["cluster_id"]),
        "from_image_id": str(row["from_image_id"]),
        "target_image_id": str(row["target_image_id"]),
        "state": row["state"],
        "current_ordinal": row["current_ordinal"],
        "error": error,
        "created_at": _timestamp(row["created_at"]),
        "updated_at": _timestamp(row["updated_at"]),
    }


def _session_json(row) -> dict[str, object]:
    workspace = row["workspace"]
    if isinstance(workspace, str):
        workspace = json.loads(workspace)
    return {
        "id": str(row["id"]),
        "team_id": str(row["team_id"]),
        "cluster_id": str(row["cluster_id"]),
        "home_instance_id": str(row["home_instance_id"]) if row["home_instance_id"] else None,
        "owner_instance_id": str(row["owner_instance_id"]) if row["owner_instance_id"] else None,
        "owner_boot_id": str(row["owner_boot_id"]) if row["owner_boot_id"] else None,
        "owner_epoch": row["owner_epoch"],
        "checkpoint_generation": str(row["checkpoint_generation"])
        if row["checkpoint_generation"]
        else None,
        "checkpoint_manifest_sha256": row["checkpoint_manifest_sha256"],
        "podium_session_id": row["podium_session_id"],
        "provider": row["provider"],
        "model": row["model"],
        "llm_endpoint_id": str(row["endpoint_id"]),
        "llm_endpoint_revision": row["endpoint_revision"],
        "workspace": dict(workspace),
        "active_task_id": str(row["active_task_id"]) if row["active_task_id"] else None,
        "queued_tasks": row["queued_tasks"],
        "blocked_reason": row["blocked_reason"],
        "created_at": _timestamp(row["created_at"]),
        "updated_at": _timestamp(row["updated_at"]),
    }


def _task_json(view: TaskView, now: datetime, *, detail: bool) -> dict[str, object]:
    row = view.row
    error = None
    if row["error_code"] is not None:
        error = {"code": row["error_code"], "message": row["error_message"] or ""}
    return {
        "id": str(row["id"]),
        "team_id": str(row["team_id"]),
        "session_id": str(row["session_id"]),
        "session_seq": row["session_seq"],
        "created_by": {"kind": row["created_by_kind"], "id": row["created_by_id"]},
        "state": row["state"],
        "queue_reason": view.queue_reason,
        "instance_id": str(row["instance_id"]) if row["instance_id"] else None,
        "podium_session_id": row["podium_session_id"],
        "podium_turn_id": row["podium_turn_id"],
        "response": row["response"] if detail else None,
        "waiting": _public_waiting(row["waiting"]) if detail else None,
        "error": error,
        "created_at": _timestamp(row["created_at"]),
        "updated_at": _timestamp(row["updated_at"]),
        "deadline_at": _timestamp(row["deadline_at"]),
        "started_at": _timestamp(row["started_at"]) if row["started_at"] else None,
        "finished_at": _timestamp(row["finished_at"]) if row["finished_at"] else None,
        "observed_at": _timestamp(row["observed_at"]) if row["observed_at"] else None,
        "phase": row["phase"],
        "observation": task_observation(row, now),
    }


def _public_waiting(value: object) -> dict[str, object] | None:
    if isinstance(value, str):
        value = json.loads(value)
    if not isinstance(value, dict):
        return None
    questions = value.get("questions", [])
    if not isinstance(questions, list):
        questions = []
    return {
        "token": value.get("token", ""),
        "kind": value.get("kind", ""),
        "title": value.get("title", ""),
        "description": value.get("description", ""),
        "options": list(value.get("options", []))
        if isinstance(value.get("options", []), list)
        else [],
        "questions": [
            {
                "title": question.get("title", ""),
                "description": question.get("description", ""),
                "options": list(question.get("options", [])),
                "multi_select": question.get("multi_select", False) is True,
            }
            for question in questions
            if isinstance(question, dict)
        ],
    }


def _task_error(error: TeamTaskError) -> web.Response:
    response = _error(error.status, error.code, error.message)
    if error.retry_after is not None:
        response.headers["Retry-After"] = str(error.retry_after)
    return response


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
    request: web.Request, team_id: str
) -> tuple[TeamActor | None, web.Response | None]:
    user = await current_web_or_bearer_user(request)
    if user is None:
        return None, unauthorized()
    store = request.app[KEY_TEAM_STORE]
    if await store.membership_role(team_id, user["id"]) != "owner":
        return None, not_found("team not found")
    return TeamActor("user", user["id"], team_id, IAM_PERMISSIONS), None


async def _actor(
    request: web.Request, team_id: str, required_permission: str | None
) -> tuple[TeamActor | None, web.Response | None]:
    user = await current_web_or_bearer_user(request)
    store = request.app[KEY_TEAM_STORE]
    if user is not None:
        role = await store.membership_role(team_id, user["id"])
        if role is None:
            return None, not_found("team not found")
        permissions = IAM_PERMISSIONS if role == "owner" else MEMBER_PERMISSIONS
        if required_permission is not None and required_permission not in permissions:
            return None, forbidden("Team member does not have the required permission")
        return TeamActor("user", user["id"], team_id, permissions), None

    token = bearer_token(request)
    if token is None or not is_iam_credential_token(token):
        return None, unauthorized()
    credential = await store.authenticate_iam(sha256_digest(token), datetime.now(UTC))
    if credential is None:
        return None, unauthorized()
    if str(credential["team_id"]) != team_id:
        return None, not_found("team not found")
    permissions = frozenset(credential["permissions"])
    if required_permission is not None and required_permission not in permissions:
        return None, forbidden("IAM account does not have the required permission")
    return (
        TeamActor(
            "iam",
            str(credential["iam_account_id"]),
            team_id,
            permissions,
        ),
        None,
    )


def _team_id(request: web.Request) -> str | None:
    return _canonical_uuid(request.match_info["team_id"])


async def handle_create_team(request: web.Request) -> web.Response:
    user = await current_web_or_bearer_user(request)
    if user is None:
        return unauthorized()
    body = await _json_object(request, {"name"}, {"name"})
    if body is None:
        return bad_request("name is required")
    name = _name(body["name"])
    store = request.app[KEY_TEAM_STORE]
    if name is None:
        return bad_request("name must contain 1 to 80 characters")
    row = await store.create_team(str(uuid.uuid4()), name, user["id"], datetime.now(UTC))
    return _response({**_team_json(row), "role": "owner"}, 201)


async def handle_list_teams(request: web.Request) -> web.Response:
    user = await current_web_or_bearer_user(request)
    if user is None:
        return unauthorized()
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    rows, total = await request.app[KEY_TEAM_STORE].list_teams_for_user(user["id"], *pagination)
    return _response({"items": [_team_json(row) for row in rows], "total": total})


async def handle_get_team(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    if team_id is None:
        return not_found("team not found")
    _principal, reject = await _actor(request, team_id, None)
    if reject is not None:
        return reject
    row = await request.app[KEY_TEAM_STORE].get_team(team_id)
    return not_found("team not found") if row is None else _response(_team_json(row))


async def handle_update_team(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    if team_id is None:
        return not_found("team not found")
    _principal, reject = await _owner(request, team_id)
    if reject is not None:
        return reject
    body = await _json_object(request, {"name"}, {"name"})
    if body is None:
        return bad_request("name is required")
    name = _name(body["name"])
    if name is None:
        return bad_request("name must contain 1 to 80 characters")
    row = await request.app[KEY_TEAM_STORE].rename_team(team_id, name)
    if row is None:
        return not_found("team not found")
    return _response({**_team_json(row), "role": "owner"})


async def handle_create_iam_account(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    if team_id is None:
        return not_found("team not found")
    _principal, reject = await _owner(request, team_id)
    if reject is not None:
        return reject
    body = await _json_object(request, {"name", "permissions"}, {"name", "permissions"})
    if body is None:
        return bad_request("name and permissions are required")
    name = _name(body["name"])
    permissions = _permissions(body["permissions"])
    if name is None or permissions is None:
        return bad_request("name or permissions are invalid")
    row = await request.app[KEY_TEAM_STORE].create_iam_account(
        team_id, str(uuid.uuid4()), name, permissions, datetime.now(UTC)
    )
    return _response(_iam_account_json(row), 201)


async def handle_list_iam_accounts(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    if team_id is None:
        return not_found("team not found")
    _principal, reject = await _owner(request, team_id)
    if reject is not None:
        return reject
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    rows, total = await request.app[KEY_TEAM_STORE].list_iam_accounts(team_id, *pagination)
    return _response({"items": [_iam_account_json(row) for row in rows], "total": total})


async def handle_update_iam_account(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    account_id = _canonical_uuid(request.match_info["iam_account_id"])
    if team_id is None or account_id is None:
        return not_found("IAM account not found")
    _principal, reject = await _owner(request, team_id)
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
    row = await request.app[KEY_TEAM_STORE].update_iam_account(
        team_id,
        account_id,
        name=name,
        permissions=permissions,
        enabled=enabled if isinstance(enabled, bool) else None,
        now=datetime.now(UTC),
    )
    return not_found("IAM account not found") if row is None else _response(_iam_account_json(row))


async def handle_create_iam_credential(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    account_id = _canonical_uuid(request.match_info["iam_account_id"])
    if team_id is None or account_id is None:
        return not_found("IAM account not found")
    _principal, reject = await _owner(request, team_id)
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
    row = await request.app[KEY_TEAM_STORE].create_iam_credential(
        team_id,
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
    team_id = _team_id(request)
    account_id = _canonical_uuid(request.match_info["iam_account_id"])
    if team_id is None or account_id is None:
        return not_found("IAM account not found")
    _principal, reject = await _owner(request, team_id)
    if reject is not None:
        return reject
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    result = await request.app[KEY_TEAM_STORE].list_iam_credentials(
        team_id, account_id, *pagination
    )
    if result is None:
        return not_found("IAM account not found")
    rows, total = result
    return _response({"items": [_credential_json(row) for row in rows], "total": total})


async def handle_revoke_iam_credential(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    account_id = _canonical_uuid(request.match_info["iam_account_id"])
    credential_id = _canonical_uuid(request.match_info["credential_id"])
    if team_id is None or account_id is None or credential_id is None:
        return not_found("credential not found")
    _principal, reject = await _owner(request, team_id)
    if reject is not None:
        return reject
    found = await request.app[KEY_TEAM_STORE].revoke_iam_credential(
        team_id, account_id, credential_id, datetime.now(UTC)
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


def _request_key(request: web.Request) -> str | None:
    value = request.headers.get("Idempotency-Key")
    if value is None or not 1 <= len(value) <= 128:
        return None
    try:
        value.encode("ascii")
    except UnicodeEncodeError:
        return None
    return value


def _task_create(value: object) -> dict[str, object] | None:
    if (
        not isinstance(value, dict)
        or not value.keys()
        <= {
            "text",
            "agent",
            "thought_level",
            "timeout_seconds",
        }
        or "text" not in value
    ):
        return None
    text = value["text"]
    if not _text(text):
        return None
    agent = value.get("agent")
    thought_level = value.get("thought_level")
    if ("agent" in value and not _short_value(agent)) or (
        "thought_level" in value and not _short_value(thought_level)
    ):
        return None
    timeout = value.get("timeout_seconds", 3600)
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 60 <= timeout <= 86_400:
        return None
    return {
        "text": text,
        "agent": agent,
        "thought_level": thought_level,
        "timeout_seconds": timeout,
    }


def _workspace(value: object) -> dict[str, object] | None:
    if value is None:
        return {"kind": "private"}
    if not isinstance(value, dict) or "kind" not in value:
        return None
    if value == {"kind": "private"}:
        return {"kind": "private"}
    if value.keys() != {"kind", "path"} or value.get("kind") != "shared":
        return None
    path = value.get("path")
    if (
        not isinstance(path, str)
        or not 1 <= len(path) <= 1024
        or path.startswith("/")
        or "\x00" in path
        or not _valid_utf8(path)
        or any(part in {"", ".", ".."} for part in path.split("/"))
    ):
        return None
    return {"kind": "shared", "path": path}


def _answer(value: object, waiting: dict[str, object]) -> dict[str, object] | None:
    if not isinstance(value, dict) or len(value) == 0:
        return None
    allowed = {"text", "choice", "answers", "decline"}
    if not value.keys() <= allowed:
        return None
    selected = [name for name in allowed if name in value]
    if "decline" in value:
        if selected != ["decline"] or value["decline"] is not True:
            return None
        return None if waiting.get("kind") == "permission" else {"decline": True}
    questions = waiting.get("questions", [])
    if not isinstance(questions, list):
        return None
    if len(questions) > 1:
        if selected != ["answers"] or not isinstance(value["answers"], list):
            return None
        answers = value["answers"]
        if len(answers) != len(questions):
            return None
        normalized: list[dict[str, object]] = []
        for question_answer, question in zip(answers, questions, strict=True):
            item = _question_answer(question_answer, question, waiting.get("kind") == "permission")
            if item is None:
                return None
            normalized.append(item)
        if _answer_text_size({"answers": normalized}) > 1024 * 1024:
            return None
        return {"answers": normalized}
    if "answers" in value:
        return None
    question = (
        questions[0]
        if questions
        else {
            "options": waiting.get("options", []),
            "multi_select": False,
        }
    )
    normalized = _question_answer(value, question, waiting.get("kind") == "permission")
    if normalized is None or _answer_text_size(normalized) > 1024 * 1024:
        return None
    return normalized


def _question_answer(value: object, question: object, permission: bool) -> dict[str, object] | None:
    if (
        not isinstance(value, dict)
        or not value.keys() <= {"choice", "text"}
        or not value
        or not isinstance(question, dict)
    ):
        return None
    result: dict[str, object] = {}
    options = question.get("options", [])
    if not isinstance(options, list) or any(not isinstance(item, str) for item in options):
        return None
    if "choice" in value:
        choice = value["choice"]
        if question.get("multi_select", False) is True:
            if (
                not isinstance(choice, list)
                or not choice
                or any(not isinstance(item, str) or item not in options for item in choice)
                or len(set(choice)) != len(choice)
            ):
                return None
            result["choice"] = list(choice)
        else:
            if not isinstance(choice, str) or choice not in options:
                return None
            result["choice"] = choice
    if "text" in value:
        if permission or not _text(value["text"]):
            return None
        result["text"] = value["text"]
    return result or None


def _answer_text_size(answer: dict[str, object]) -> int:
    total = 0
    text = answer.get("text")
    if isinstance(text, str):
        total += len(text.encode("utf-8"))
    answers = answer.get("answers")
    if isinstance(answers, list):
        for item in answers:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                total += len(item["text"].encode("utf-8"))
    return total


def _text(value: object) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        return len(value.encode("utf-8")) <= 1024 * 1024
    except UnicodeEncodeError:
        return False


def _short_value(value: object) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= 100 and _valid_utf8(value)


def _valid_utf8(value: str) -> bool:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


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
    team_id = _team_id(request)
    if team_id is None:
        return not_found("team not found")
    _principal, reject = await _actor(request, team_id, "config:write")
    if reject is not None:
        return reject
    store = request.app[KEY_TEAM_STORE]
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
        team_id,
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
    team_id = _team_id(request)
    if team_id is None:
        return not_found("team not found")
    _principal, reject = await _actor(request, team_id, "config:read")
    if reject is not None:
        return reject
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    rows, total = await request.app[KEY_TEAM_STORE].list_endpoints(team_id, *pagination)
    return _response({"items": [_endpoint_json(row) for row in rows], "total": total})


async def handle_get_endpoint(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    endpoint_id = _canonical_uuid(request.match_info["endpoint_id"])
    if team_id is None or endpoint_id is None:
        return not_found("endpoint not found")
    _principal, reject = await _actor(request, team_id, "config:read")
    if reject is not None:
        return reject
    row = await request.app[KEY_TEAM_STORE].get_endpoint(team_id, endpoint_id)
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
    team_id = _team_id(request)
    endpoint_id = _canonical_uuid(request.match_info["endpoint_id"])
    if team_id is None or endpoint_id is None:
        return not_found("endpoint not found")
    _principal, reject = await _actor(request, team_id, "config:write")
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
    status, row = await request.app[KEY_TEAM_STORE].update_endpoint(
        team_id, endpoint_id, revision, changes, datetime.now(UTC)
    )
    if status == "not_found":
        return not_found("endpoint not found")
    if status == "revision_mismatch":
        return _error(412, "precondition_failed", "endpoint revision does not match")
    assert row is not None
    return _response(_endpoint_json(row))


def _artifacts(request: web.Request) -> TeamArtifacts | None:
    return request.app.get(KEY_TEAM_ARTIFACTS)


def _artifact_error(error: ArtifactError) -> web.Response:
    return _error(error.status, error.code, str(error))


async def handle_create_image_upload(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    if team_id is None:
        return not_found("team not found")
    _principal, reject = await _actor(request, team_id, "config:write")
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
        upload, credentials = await artifacts.create_upload(team_id, name, datetime.now(UTC))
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
    team_id = _team_id(request)
    upload_id = _canonical_uuid(request.match_info["upload_id"])
    if team_id is None or upload_id is None:
        return not_found("image upload not found")
    _principal, reject = await _actor(request, team_id, "config:read")
    if reject is not None:
        return reject
    artifacts = _artifacts(request)
    if artifacts is None:
        return _error(503, "image_upload_unavailable", "runtime images are not configured")
    row = await artifacts.get_upload(team_id, upload_id, datetime.now(UTC))
    return not_found("image upload not found") if row is None else _response(_upload_json(row))


async def handle_complete_image_upload(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    upload_id = _canonical_uuid(request.match_info["upload_id"])
    if team_id is None or upload_id is None:
        return not_found("image upload not found")
    _principal, reject = await _actor(request, team_id, "config:write")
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
            team_id,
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
    team_id = _team_id(request)
    if team_id is None:
        return not_found("team not found")
    _principal, reject = await _actor(request, team_id, "config:read")
    if reject is not None:
        return reject
    artifacts = _artifacts(request)
    if artifacts is None:
        return _error(503, "image_upload_unavailable", "runtime images are not configured")
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    rows, total = await artifacts.list_images(team_id, *pagination)
    return _response({"items": [_image_json(row) for row in rows], "total": total})


async def handle_update_image(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    image_id = _canonical_uuid(request.match_info["image_id"])
    if team_id is None or image_id is None:
        return not_found("image not found")
    _principal, reject = await _actor(request, team_id, "config:write")
    if reject is not None:
        return reject
    artifacts = _artifacts(request)
    if artifacts is None:
        return _error(503, "image_upload_unavailable", "runtime images are not configured")
    body = await _json_object(request, {"enabled"}, {"enabled"})
    if body is None or not isinstance(body["enabled"], bool):
        return bad_request("enabled must be a boolean")
    try:
        row = await artifacts.update_image(team_id, image_id, body["enabled"])
    except ArtifactError as exc:
        return _artifact_error(exc)
    return _response(_image_json(row))


async def handle_create_volume(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    if team_id is None:
        return not_found("team not found")
    _principal, reject = await _actor(request, team_id, "config:write")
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
        row = await artifacts.register_volume(team_id, name, str(claim_name), datetime.now(UTC))
    except ArtifactError as exc:
        return _artifact_error(exc)
    except ResourceReconcileError as exc:
        status = 409 if exc.permanent else 503
        return _error(status, exc.code, str(exc))
    return _response(_volume_json(row), 201)


async def handle_list_volumes(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    if team_id is None:
        return not_found("team not found")
    _principal, reject = await _actor(request, team_id, "config:read")
    if reject is not None:
        return reject
    artifacts = _artifacts(request)
    if artifacts is None:
        return _error(503, "resource_reconcile_unavailable", "runtime resources are not configured")
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    rows, total = await artifacts.list_volumes(team_id, *pagination)
    return _response({"items": [_volume_json(row) for row in rows], "total": total})


async def handle_update_volume(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    volume_id = _canonical_uuid(request.match_info["volume_id"])
    if team_id is None or volume_id is None:
        return not_found("volume not found")
    _principal, reject = await _actor(request, team_id, "config:write")
    if reject is not None:
        return reject
    artifacts = _artifacts(request)
    if artifacts is None:
        return _error(503, "resource_reconcile_unavailable", "runtime resources are not configured")
    body = await _json_object(request, {"enabled"}, {"enabled"})
    if body is None or not isinstance(body["enabled"], bool):
        return bad_request("enabled must be a boolean")
    try:
        row = await artifacts.update_volume(team_id, volume_id, body["enabled"])
    except ArtifactError as exc:
        return _artifact_error(exc)
    return _response(_volume_json(row))


def _runtime_resources(request: web.Request) -> TeamResources | None:
    return request.app.get(KEY_TEAM_RESOURCES)


def _resource_error(error: RuntimeResourceError) -> web.Response:
    status = 404 if error.code.endswith("_not_found") else 409
    return _error(status, error.code, str(error))


async def handle_create_runtime_cluster(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    if team_id is None:
        return not_found("team not found")
    _principal, reject = await _actor(request, team_id, "config:write")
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
            team_id=team_id,
            image_id=image_id,
            replicas=replicas,
            max_baton_processes=maximum,
            shared_volume_id=shared_volume_id,
            now=datetime.now(UTC),
        )
    except RuntimeResourceError as exc:
        return _resource_error(exc)
    payload = _runtime_cluster_json(row)
    payload["default_image_id"] = await resources.default_image_id()
    return _response(payload, 201)


async def handle_get_runtime_cluster(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    if team_id is None:
        return not_found("runtime cluster not found")
    _principal, reject = await _actor(request, team_id, "config:read")
    if reject is not None:
        return reject
    resources = _runtime_resources(request)
    if resources is None:
        return _error(503, "resource_reconcile_unavailable", "runtime resources are not configured")
    row = await resources.get_cluster(team_id)
    if row is None:
        return not_found("runtime cluster not found")
    payload = _runtime_cluster_json(row)
    payload["default_image_id"] = await resources.default_image_id()
    return _response(payload)


async def handle_list_runtime_instances(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    if team_id is None:
        return not_found("runtime cluster not found")
    _principal, reject = await _actor(request, team_id, "config:read")
    if reject is not None:
        return reject
    resources = _runtime_resources(request)
    if resources is None:
        return _error(503, "resource_reconcile_unavailable", "runtime resources are not configured")
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    if await resources.get_cluster(team_id) is None:
        return not_found("runtime cluster not found")
    rows, total = await resources.list_instances(team_id, *pagination)
    return _response({"items": [_runtime_instance_json(row) for row in rows], "total": total})


async def handle_list_podiums(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    if team_id is None:
        return not_found("team not found")
    _principal, reject = await _actor(request, team_id, "tasks:read")
    if reject is not None:
        return reject
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    rows, total = await request.app[KEY_TEAM_STORE].list_runtime_instances_for_proxy(
        team_id, *pagination
    )
    return _response(
        {"items": [_podium_descriptor_json(request, row) for row in rows], "total": total}
    )


async def handle_scale_runtime_cluster(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    if team_id is None:
        return not_found("runtime cluster not found")
    _principal, reject = await _actor(request, team_id, "config:write")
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
            team_id=team_id,
            replicas=replicas,
            request_key=request_key,
            now=datetime.now(UTC),
        )
    except RuntimeResourceError as exc:
        return _resource_error(exc)
    stored = await resources.get_scale_operation(team_id, str(row["id"]))
    assert stored is not None
    return _response(_scale_operation_json(stored), 200 if completed else 202)


async def handle_get_scale_operation(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    operation_id = _canonical_uuid(request.match_info["operation_id"])
    if team_id is None or operation_id is None:
        return not_found("scale operation not found")
    _principal, reject = await _actor(request, team_id, "config:read")
    if reject is not None:
        return reject
    resources = _runtime_resources(request)
    if resources is None:
        return _error(503, "resource_reconcile_unavailable", "runtime resources are not configured")
    row = await resources.get_scale_operation(team_id, operation_id)
    return (
        not_found("scale operation not found")
        if row is None
        else _response(_scale_operation_json(row))
    )


async def handle_upgrade_runtime_cluster(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    if team_id is None:
        return not_found("runtime cluster not found")
    _principal, reject = await _actor(request, team_id, "config:write")
    if reject is not None:
        return reject
    resources = _runtime_resources(request)
    if resources is None:
        return _error(503, "resource_reconcile_unavailable", "runtime resources are not configured")
    request_key = request.headers.get("Idempotency-Key", "")
    if not 1 <= len(request_key) <= 255:
        return bad_request("Idempotency-Key is required and must contain 1 to 255 characters")
    body = await _json_object(request, {"image_id"}, {"image_id"})
    image_id = (
        _canonical_uuid(body["image_id"])
        if body is not None and isinstance(body["image_id"], str)
        else None
    )
    if image_id is None:
        return bad_request("image_id must be a UUID")
    try:
        row, completed = await resources.request_upgrade(
            team_id=team_id,
            image_id=image_id,
            request_key=request_key,
            now=datetime.now(UTC),
        )
    except RuntimeResourceError as exc:
        return _resource_error(exc)
    stored = await resources.get_upgrade_operation(team_id, str(row["id"]))
    assert stored is not None
    return _response(_upgrade_operation_json(stored), 200 if completed else 202)


async def handle_get_upgrade_operation(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    operation_id = _canonical_uuid(request.match_info["operation_id"])
    if team_id is None or operation_id is None:
        return not_found("upgrade operation not found")
    _principal, reject = await _actor(request, team_id, "config:read")
    if reject is not None:
        return reject
    resources = _runtime_resources(request)
    if resources is None:
        return _error(503, "resource_reconcile_unavailable", "runtime resources are not configured")
    row = await resources.get_upgrade_operation(team_id, operation_id)
    return (
        not_found("upgrade operation not found")
        if row is None
        else _response(_upgrade_operation_json(row))
    )


async def handle_get_current_upgrade(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    if team_id is None:
        return not_found("runtime cluster not found")
    _principal, reject = await _actor(request, team_id, "config:read")
    if reject is not None:
        return reject
    resources = _runtime_resources(request)
    if resources is None:
        return _error(503, "resource_reconcile_unavailable", "runtime resources are not configured")
    row = await resources.get_latest_upgrade_operation(team_id)
    return (
        not_found("no upgrade operation was ever requested")
        if row is None
        else _response(_upgrade_operation_json(row))
    )


async def handle_create_session(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    if team_id is None:
        return not_found("team not found")
    actor, reject = await _actor(request, team_id, "tasks:create")
    if reject is not None:
        return reject
    request_key = _request_key(request)
    if request_key is None:
        return bad_request("Idempotency-Key is required and must be 1 to 128 ASCII characters")
    body = await _json_object(
        request,
        {"llm_endpoint_id", "model", "workspace", "first_task"},
        {"llm_endpoint_id", "model", "first_task"},
    )
    if body is None:
        return bad_request("session request fields are invalid")
    endpoint_id = _canonical_uuid(
        body["llm_endpoint_id"] if isinstance(body["llm_endpoint_id"], str) else ""
    )
    model = body["model"]
    workspace = _workspace(body.get("workspace"))
    first_task = _task_create(body["first_task"])
    if (
        endpoint_id is None
        or not isinstance(model, str)
        or not _valid_utf8(model)
        or _models([model]) is None
        or workspace is None
        or first_task is None
    ):
        return bad_request("session request fields are invalid")
    assert actor is not None
    try:
        _status, session, task = await request.app[KEY_TEAM_TASKS].create_session(
            team_id=team_id,
            created_by_kind=actor.kind,
            created_by_id=actor.id,
            endpoint_id=endpoint_id,
            model=model,
            workspace=workspace,
            first_task=first_task,
            request_key=request_key,
            now=datetime.now(UTC),
        )
    except TeamTaskError as exc:
        return _task_error(exc)
    now = datetime.now(UTC)
    return _response(
        {"session": _session_json(session), "task": _task_json(task, now, detail=True)},
        202,
    )


async def handle_list_sessions(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    if team_id is None:
        return not_found("team not found")
    _actor_value, reject = await _actor(request, team_id, "tasks:read")
    if reject is not None:
        return reject
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    rows, total = await request.app[KEY_TEAM_TASKS].list_sessions(team_id, *pagination)
    return _response({"items": [_session_json(row) for row in rows], "total": total})


async def handle_get_session(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    session_id = _canonical_uuid(request.match_info["session_id"])
    if team_id is None or session_id is None:
        return not_found("session not found")
    _actor_value, reject = await _actor(request, team_id, "tasks:read")
    if reject is not None:
        return reject
    row = await request.app[KEY_TEAM_TASKS].get_session(team_id, session_id)
    return not_found("session not found") if row is None else _response(_session_json(row))


async def handle_create_task(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    session_id = _canonical_uuid(request.match_info["session_id"])
    if team_id is None or session_id is None:
        return not_found("session not found")
    actor, reject = await _actor(request, team_id, "tasks:create")
    if reject is not None:
        return reject
    request_key = _request_key(request)
    if request_key is None:
        return bad_request("Idempotency-Key is required and must be 1 to 128 ASCII characters")
    body = await _json_object(
        request, {"text", "agent", "thought_level", "timeout_seconds"}, {"text"}
    )
    task = _task_create(body)
    if task is None:
        return bad_request("task request fields are invalid")
    assert actor is not None
    try:
        _status, view = await request.app[KEY_TEAM_TASKS].create_task(
            team_id=team_id,
            session_id=session_id,
            created_by_kind=actor.kind,
            created_by_id=actor.id,
            task=task,
            request_key=request_key,
            now=datetime.now(UTC),
        )
    except TeamTaskError as exc:
        return _task_error(exc)
    return _response(_task_json(view, datetime.now(UTC), detail=True), 202)


async def handle_list_tasks(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    if team_id is None:
        return not_found("team not found")
    _actor_value, reject = await _actor(request, team_id, "tasks:read")
    if reject is not None:
        return reject
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    state = request.query.get("state")
    if state is not None and state not in TASK_STATES:
        return bad_request("state is invalid")
    session_id_value = request.query.get("session_id")
    session_id = _canonical_uuid(session_id_value) if session_id_value is not None else None
    if session_id_value is not None and session_id is None:
        return bad_request("session_id must be a UUID")
    tasks = request.app[KEY_TEAM_TASKS]
    if session_id is not None and await tasks.get_session(team_id, session_id) is None:
        return not_found("session not found")
    now = datetime.now(UTC)
    rows, total = await tasks.list_tasks(
        team_id,
        session_id=session_id,
        state=state,
        limit=pagination[0],
        offset=pagination[1],
        session_order=False,
        now=now,
    )
    return _response(
        {"items": [_task_json(row, now, detail=False) for row in rows], "total": total}
    )


async def handle_list_session_tasks(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    session_id = _canonical_uuid(request.match_info["session_id"])
    if team_id is None or session_id is None:
        return not_found("session not found")
    _actor_value, reject = await _actor(request, team_id, "tasks:read")
    if reject is not None:
        return reject
    tasks = request.app[KEY_TEAM_TASKS]
    if await tasks.get_session(team_id, session_id) is None:
        return not_found("session not found")
    pagination = _pagination(request)
    if isinstance(pagination, web.Response):
        return pagination
    now = datetime.now(UTC)
    rows, total = await tasks.list_tasks(
        team_id,
        session_id=session_id,
        state=None,
        limit=pagination[0],
        offset=pagination[1],
        session_order=True,
        now=now,
    )
    return _response(
        {"items": [_task_json(row, now, detail=False) for row in rows], "total": total}
    )


async def handle_get_task(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    task_id = _canonical_uuid(request.match_info["task_id"])
    if team_id is None or task_id is None:
        return not_found("task not found")
    _actor_value, reject = await _actor(request, team_id, "tasks:read")
    if reject is not None:
        return reject
    now = datetime.now(UTC)
    view = await request.app[KEY_TEAM_TASKS].get_task(team_id, task_id, now)
    return (
        not_found("task not found")
        if view is None
        else _response(_task_json(view, now, detail=True))
    )


async def handle_cancel_task(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    task_id = _canonical_uuid(request.match_info["task_id"])
    if team_id is None or task_id is None:
        return not_found("task not found")
    _actor_value, reject = await _actor(request, team_id, "tasks:cancel")
    if reject is not None:
        return reject
    body = await _json_object(request, set(), set())
    if body is None:
        return bad_request("cancel request must be an empty JSON object")
    now = datetime.now(UTC)
    try:
        view = await request.app[KEY_TEAM_TASKS].cancel_task(team_id, task_id, now)
    except TeamTaskError as exc:
        return _task_error(exc)
    status = 200 if view.row["state"] in TERMINAL_TASK_STATES else 202
    return _response(_task_json(view, now, detail=True), status)


async def handle_answer_task(request: web.Request) -> web.Response:
    team_id = _team_id(request)
    task_id = _canonical_uuid(request.match_info["task_id"])
    if team_id is None or task_id is None:
        return not_found("task not found")
    _actor_value, reject = await _actor(request, team_id, "tasks:answer")
    if reject is not None:
        return reject
    request_key = _request_key(request)
    if request_key is None:
        return bad_request("Idempotency-Key is required and must be 1 to 128 ASCII characters")
    body = await _json_object(request, {"waiting_token", "answer"}, {"waiting_token", "answer"})
    if body is None:
        return bad_request("waiting_token and answer are required")
    waiting_token = _canonical_uuid(
        body["waiting_token"] if isinstance(body["waiting_token"], str) else ""
    )
    if waiting_token is None:
        return _error(409, "not_waiting", "task is not waiting for this answer")
    request_hash = canonical_request_hash(
        {"waiting_token": waiting_token, "answer": body["answer"]}
    )
    existing = await request.app[KEY_TEAM_STORE].get_idempotent_request(
        team_id=team_id,
        operation="answer_task",
        parent_id=task_id,
        key=request_key,
        request_hash=request_hash,
    )
    now = datetime.now(UTC)
    tasks = request.app[KEY_TEAM_TASKS]
    if existing is not None:
        if existing.status == "conflict":
            return _error(
                409,
                "idempotency_conflict",
                "Idempotency-Key was already used for a different request",
            )
        replayed = await tasks.get_task(team_id, task_id, now)
        return (
            not_found("task not found")
            if replayed is None
            else _response(_task_json(replayed, now, detail=True), 202)
        )
    current = await tasks.get_task(team_id, task_id, now)
    if current is None:
        return not_found("task not found")
    waiting = _public_waiting(current.row["waiting"])
    if waiting is None or waiting.get("token") != waiting_token:
        return _error(409, "not_waiting", "task is not waiting for this answer")
    answer = _answer(body["answer"], waiting)
    if answer is None:
        return bad_request("answer does not match the current waiting request")
    try:
        _status, view = await tasks.create_answer(
            team_id=team_id,
            task_id=task_id,
            waiting_revision=waiting_token,
            answer=answer,
            request_key=request_key,
            now=now,
        )
    except TeamTaskError as exc:
        return _task_error(exc)
    return _response(_task_json(view, datetime.now(UTC), detail=True), 202)


def register_team_routes(app: web.Application) -> None:
    router = app.router
    prefix = TEAM_API_PREFIX
    router.add_post(f"{prefix}/teams", handle_create_team)
    router.add_get(f"{prefix}/teams", handle_list_teams)
    router.add_get(f"{prefix}/teams/{{team_id}}", handle_get_team)
    router.add_patch(f"{prefix}/teams/{{team_id}}", handle_update_team)
    router.add_get(f"{prefix}/teams/{{team_id}}/podiums", handle_list_podiums)
    router.add_post(f"{prefix}/teams/{{team_id}}/iam-accounts", handle_create_iam_account)
    router.add_get(f"{prefix}/teams/{{team_id}}/iam-accounts", handle_list_iam_accounts)
    router.add_patch(
        f"{prefix}/teams/{{team_id}}/iam-accounts/{{iam_account_id}}",
        handle_update_iam_account,
    )
    credential_path = f"{prefix}/teams/{{team_id}}/iam-accounts/{{iam_account_id}}/credentials"
    router.add_post(credential_path, handle_create_iam_credential)
    router.add_get(credential_path, handle_list_iam_credentials)
    router.add_delete(f"{credential_path}/{{credential_id}}", handle_revoke_iam_credential)
    endpoint_path = f"{prefix}/teams/{{team_id}}/llm-endpoints"
    router.add_post(endpoint_path, handle_create_endpoint)
    router.add_get(endpoint_path, handle_list_endpoints)
    router.add_get(f"{endpoint_path}/{{endpoint_id}}", handle_get_endpoint)
    router.add_patch(f"{endpoint_path}/{{endpoint_id}}", handle_update_endpoint)
    upload_path = f"{prefix}/teams/{{team_id}}/image-uploads"
    router.add_post(upload_path, handle_create_image_upload)
    router.add_get(f"{upload_path}/{{upload_id}}", handle_get_image_upload)
    router.add_post(f"{upload_path}/{{upload_id}}/complete", handle_complete_image_upload)
    image_path = f"{prefix}/teams/{{team_id}}/images"
    router.add_get(image_path, handle_list_images)
    router.add_patch(f"{image_path}/{{image_id}}", handle_update_image)
    volume_path = f"{prefix}/teams/{{team_id}}/volumes"
    router.add_post(volume_path, handle_create_volume)
    router.add_get(volume_path, handle_list_volumes)
    router.add_patch(f"{volume_path}/{{volume_id}}", handle_update_volume)
    cluster_path = f"{prefix}/teams/{{team_id}}/runtime-cluster"
    router.add_post(cluster_path, handle_create_runtime_cluster)
    router.add_get(cluster_path, handle_get_runtime_cluster)
    router.add_get(f"{cluster_path}/instances", handle_list_runtime_instances)
    router.add_post(f"{cluster_path}/scale", handle_scale_runtime_cluster)
    router.add_get(f"{cluster_path}/scale-operations/{{operation_id}}", handle_get_scale_operation)
    router.add_post(f"{cluster_path}/upgrade", handle_upgrade_runtime_cluster)
    router.add_get(f"{cluster_path}/upgrade", handle_get_current_upgrade)
    router.add_get(
        f"{cluster_path}/upgrade-operations/{{operation_id}}", handle_get_upgrade_operation
    )
    session_path = f"{prefix}/teams/{{team_id}}/sessions"
    router.add_post(session_path, handle_create_session)
    router.add_get(session_path, handle_list_sessions)
    router.add_get(f"{session_path}/{{session_id}}", handle_get_session)
    router.add_post(f"{session_path}/{{session_id}}/tasks", handle_create_task)
    router.add_get(f"{session_path}/{{session_id}}/tasks", handle_list_session_tasks)
    task_path = f"{prefix}/teams/{{team_id}}/tasks"
    router.add_get(task_path, handle_list_tasks)
    router.add_get(f"{task_path}/{{task_id}}", handle_get_task)
    router.add_post(f"{task_path}/{{task_id}}/cancel", handle_cancel_task)
    router.add_post(f"{task_path}/{{task_id}}/answers", handle_answer_task)
