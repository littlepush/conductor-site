"""The uniform JSON error shape and request body parsing (design doc §4, §6).

Error shape: ``{"error": {"code": "...", "message": "..."}}``. Status code
semantics: 400 bad_request / 401 unauthorized / 403 forbidden / 404 not_found
/ 409 conflict / 429 too_many_requests / 502 upstream_error / 503
service_offline / 504 upstream_timeout. All user-visible text is English.

Request bodies are strict: the body must be a JSON object, unknown fields are
rejected (design doc §6: "unlisted fields are not accepted"), and every
listed field must be present with a string value.

Usage examples:
    return unauthorized("email or password is incorrect")
    body = await parse_json_body(request, {"email": str, "password": str})
    if body is None:
        return bad_request("email and password must be strings")
"""

from __future__ import annotations

import json
from collections.abc import Mapping

from aiohttp import web

# The status -> error code mapping of design doc §4.
_STATUS_CODES = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    409: "conflict",
    429: "too_many_requests",
    502: "upstream_error",
    503: "service_offline",
    504: "upstream_timeout",
}


def error_code_for_status(status: int) -> str:
    """The contract error code for an HTTP status (bad_request for other 4xx, internal_error otherwise)."""
    code = _STATUS_CODES.get(status)
    if code is not None:
        return code
    return "bad_request" if 400 <= status < 500 else "internal_error"


def error_response(status: int, code: str, message: str) -> web.Response:
    """Construct the uniform error response."""
    return web.json_response({"error": {"code": code, "message": message}}, status=status)


def bad_request(message: str) -> web.Response:
    return error_response(400, "bad_request", message)


def unauthorized(message: str = "authentication required") -> web.Response:
    return error_response(401, "unauthorized", message)


def forbidden(message: str) -> web.Response:
    return error_response(403, "forbidden", message)


def not_found(message: str) -> web.Response:
    return error_response(404, "not_found", message)


def conflict(message: str) -> web.Response:
    return error_response(409, "conflict", message)


def too_many_requests(retry_after_seconds: int) -> web.Response:
    """429 with the Retry-After header of design doc §6 (at least one second)."""
    response = error_response(429, "too_many_requests", "too many requests, retry later")
    response.headers["Retry-After"] = str(max(1, retry_after_seconds))
    return response


async def parse_json_body(request: web.Request, fields: Mapping[str, type]) -> dict | None:
    """Parse and shape-check the JSON body against the contract fields.

    Returns the body dict, or None when the payload is not a JSON object, an
    unlisted field appears (design doc §6), a listed field is missing, or a
    value has the wrong type. The caller turns None into a 400 response.
    """

    def reject_non_finite(value: str) -> None:
        raise ValueError(f"non-finite JSON number: {value}")

    try:
        body = await request.json(
            loads=lambda text: json.loads(text, parse_constant=reject_non_finite)
        )
    except Exception:
        return None
    if not isinstance(body, dict):
        return None
    for key in body:
        if key not in fields:
            return None
    for key, expected_type in fields.items():
        if key not in body or not isinstance(body[key], expected_type):
            return None
    return body


async def ensure_no_request_fields(request: web.Request) -> web.Response | None:
    """The body guard for the WRITE endpoints that define no request fields (design doc §6).

    §6: unlisted fields are not accepted, and these write endpoints list
    none — so an attached body is only acceptable as an empty JSON object;
    any field in it (or a payload that is not a JSON object) answers 400.
    A request without a body passes; the handler continues when None is
    returned. Read endpoints (GET) never call this guard: reads do not
    validate (the repository rule keeps validation at write entries only).
    """
    if not request.body_exists:
        return None
    if await parse_json_body(request, {}) is None:
        return bad_request("this endpoint accepts no request fields")
    return None
