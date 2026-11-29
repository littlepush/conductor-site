"""The wire contract of the `/connect/v1` tunnel and the `/p/{id}` proxy
(design doc §4, §7.2).

This is the conductor-side authority for the same rules the podium connector
applies (podium/src/podium/remote/protocol.py owns the client half); the two
packages are released separately, so each keeps its own copy of the contract.

Frames: every tunnel message is one binary WebSocket message
`4-byte big-endian header length | UTF-8 JSON header | raw data`. The JSON
header carries `v` (always 1), `id` (the request id, or the literal
`connection` for hello/ready) and `type`, plus the per-type fields of the
design. HTTP body chunks travel as `request_data` / `response_data` with at
most 1 MiB of data each; a whole WebSocket message travels in one `ws_data`
frame (bounded by the maximum announced in `hello`).

The module also owns the pieces the conductor applies itself: the fixed
request and response header whitelists, the `token` query-parameter strip,
the raw/decoded path checks of §4 (encoded slash, backslash, empty or dot
segments answer 400 before routing), and the set of local paths a proxied
HTTP exchange may address.

Usage examples:
    header, data = decode_frame(message)
    message = encode_frame({"v": 1, "id": rid, "type": "response_start",
                            "status": 200, "headers": {}})
    problem = raw_path_problem(request.raw_path)   # None when acceptable
    validate_local_http_path(frame_path)           # raises ProtocolError
"""

from __future__ import annotations

import json
import struct
from typing import Any
from urllib.parse import unquote

PROTOCOL_VERSION = 1
CONNECTION_ID = "connection"

# §7.2: the JSON header is at most 16 KiB; HTTP data frames carry at most 1 MiB.
HEADER_MAX_BYTES = 16 * 1024
HTTP_DATA_MAX_BYTES = 1024 * 1024

# §7.2 request whitelist; compared case-insensitively. Everything else —
# Host, Cookie, Authorization, Connection, Transfer-Encoding, Forwarded,
# X-Forwarded-*, ... — is dropped when the request_start header is built.
FORWARDED_REQUEST_HEADERS: tuple[str, ...] = (
    "Accept",
    "Accept-Language",
    "Content-Type",
    "Content-Encoding",
    "Range",
    "If-None-Match",
    "If-Modified-Since",
    "If-Range",
    "If-Match",
    "If-Unmodified-Since",
    "Cache-Control",
    "Pragma",
)
_FORWARDED_REQUEST_HEADERS_LOWER = frozenset(name.lower() for name in FORWARDED_REQUEST_HEADERS)

# §7.2 response whitelist; response_start carries only these, and the
# conductor applies the same filter again before writing to the client.
FORWARDED_RESPONSE_HEADERS: tuple[str, ...] = (
    "Content-Type",
    "Content-Encoding",
    "Content-Language",
    "Content-Disposition",
    "Cache-Control",
    "ETag",
    "Last-Modified",
    "Expires",
    "Accept-Ranges",
    "Content-Range",
    "X-Podium-Cache",
    "Retry-After",
    "Location",
)
_FORWARDED_RESPONSE_HEADERS_LOWER = frozenset(name.lower() for name in FORWARDED_RESPONSE_HEADERS)

# The only WebSocket paths a remote client may open (§4).
FORWARDED_WS_PATHS = frozenset({"/ws/client", "/ws/terminal"})

# HTTP methods the proxy accepts for API paths; static files take GET/HEAD only.
FORWARDED_API_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"})

# §7.2: what a podium `error` frame maps to when no response headers have
# been written yet; the frame code stays the client-visible error code.
FRAME_ERROR_STATUSES = {
    "busy": 503,
    "upstream_timeout": 504,
    "upstream_error": 502,
    "protocol_error": 502,
    "service_offline": 503,
}


class ProtocolError(Exception):
    """A frame violates the wire contract; the session treats it as fatal (§7.2)."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def encode_frame(header: dict[str, Any], data: bytes = b"") -> bytes:
    """Build one tunnel message: 4-byte length prefix + JSON header + data."""
    header_bytes = json.dumps(header, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(header_bytes) > HEADER_MAX_BYTES:
        raise ProtocolError("frame header exceeds the 16 KiB limit")
    return struct.pack(">I", len(header_bytes)) + header_bytes + data


def decode_frame(message: bytes) -> tuple[dict[str, Any], bytes]:
    """Split one tunnel message into (header, data); raise ProtocolError on any violation."""
    if len(message) < 4:
        raise ProtocolError("frame shorter than the 4-byte header length prefix")
    (header_len,) = struct.unpack(">I", message[:4])
    if header_len > HEADER_MAX_BYTES:
        raise ProtocolError("frame header exceeds the 16 KiB limit")
    if len(message) < 4 + header_len:
        raise ProtocolError("frame header is truncated")
    try:
        header = json.loads(message[4 : 4 + header_len].decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ProtocolError("frame header is not valid UTF-8 JSON") from exc
    if not isinstance(header, dict):
        raise ProtocolError("frame header is not a JSON object")
    if header.get("v") != PROTOCOL_VERSION:
        raise ProtocolError("frame header carries an unsupported protocol version")
    if not isinstance(header.get("id"), str) or not header.get("id"):
        raise ProtocolError("frame header is missing the id field")
    if not isinstance(header.get("type"), str) or not header.get("type"):
        raise ProtocolError("frame header is missing the type field")
    return header, message[4 + header_len :]


def strip_token_query(query: str) -> str:
    """Remove every `token` parameter from a forwarded query string (§7.2).

    Remote credentials must never reach the local request as a query value —
    the local credential is added by the connector as a header. The remaining
    parameters keep their order and their raw spelling; a percent-encoded key
    that decodes to `token` is removed as well, because the local server
    decodes query keys the same way.
    """
    if not query:
        return ""
    kept: list[str] = []
    for part in query.split("&"):
        key = part.partition("=")[0]
        if key == "token" or unquote(key) == "token":
            continue
        kept.append(part)
    return "&".join(kept)


def validate_hello_limit(value: object) -> int | None:
    """Check the `websocket_max_message_bytes` field of hello (§7.2).

    Accepts None (the local podium sets no message limit) or a positive
    integer; a bool is rejected even though it is an int subclass. Anything
    else raises ProtocolError and the connection is refused.
    """
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ProtocolError("websocket_max_message_bytes must be null or a positive integer")
    return value


def raw_path_problem(raw_path: str) -> str | None:
    """The §4 raw-path rule a proxied request must satisfy; None when acceptable.

    The check runs on the percent-encoded request target: an encoded slash,
    an encoded or literal backslash, and an empty path segment (`//`) are
    rejected outright, and a `.` or `..` segment is rejected on the decoded
    form (covering the percent-encoded dot variants). Only the path portion
    is inspected — a raw request target may carry a query string whose
    values legitimately contain any of these characters, and §4 restricts
    path segments, not query values. Double-encoded forms that survive both
    checks stay inert: the frame carries the once-decoded path and the
    connector re-encodes every `%` when building the local URL, so the local
    server sees the literal characters back.
    """
    raw_path = raw_path.split("?", 1)[0]
    lowered = raw_path.lower()
    if "%2f" in lowered:
        return "encoded slash"
    if "%5c" in lowered or "\\" in raw_path:
        return "backslash"
    if "//" in raw_path:
        return "empty path segment"
    decoded_segments = unquote(raw_path).split("/")
    if any(segment in (".", "..") for segment in decoded_segments):
        return "dot path segment"
    return None


def validate_local_http_path(path: str) -> str:
    """Check the local path of an HTTP frame against the proxy allow-list (§4).

    Accepts `/web` and `/web/...` (static files) and the public `/api/...`
    routes; the podium-internal `/api/internal/*` and the podium-local
    management `/api/conductor/*` are never forwarded. Used both for the
    request_start path and as the rewrite-target check for Location headers
    (§7.2: only §4-allowed paths may be a rewrite target).
    """
    if not isinstance(path, str) or not path.startswith("/"):
        raise ProtocolError("path must be an absolute local path")
    if "\\" in path or "//" in path:
        raise ProtocolError("path must not contain a backslash or an empty segment")
    segments = path.split("/")[1:]
    if any(segment in (".", "..") for segment in segments):
        raise ProtocolError("path must not contain . or .. segments")
    if path.startswith("/api/"):
        if path.startswith(("/api/internal/", "/api/conductor/")):
            raise ProtocolError("internal endpoints are never forwarded")
        return path
    if path.startswith("/web/") or path == "/web":
        return path
    raise ProtocolError("only /api and /web paths may be forwarded")


def validate_local_ws_path(path: str) -> str:
    """Check the local path of a ws_open frame (§4: exactly the two client sockets)."""
    if not isinstance(path, str) or path not in FORWARDED_WS_PATHS:
        raise ProtocolError("only /ws/client and /ws/terminal may be forwarded")
    return path


def validate_forwarded_method(method: object, path: str) -> str:
    """Check the method of an HTTP request frame; static files stay GET/HEAD (§4)."""
    if not isinstance(method, str) or method.upper() not in FORWARDED_API_METHODS:
        raise ProtocolError(f"method is not allowed through the tunnel: {method!r}")
    upper = method.upper()
    if (path.startswith("/web/") or path == "/web") and upper not in ("GET", "HEAD"):
        raise ProtocolError("static files accept GET and HEAD only")
    return upper


def filter_response_headers(headers: object) -> dict[str, Any]:
    """Whitelist the response_start header object for the client (§7.2).

    A value is a string or a list of strings (a list repeats the field, order
    preserved). Content-Length is not on the whitelist, so it is always
    dropped: the conductor streams the body and decides the transfer itself.
    """
    filtered: dict[str, Any] = {}
    if headers is None:
        return filtered
    if not isinstance(headers, dict):
        raise ProtocolError("response headers must be an object")
    for name, value in headers.items():
        if not isinstance(name, str) or not name:
            raise ProtocolError("header names must be non-empty strings")
        if name.lower() not in _FORWARDED_RESPONSE_HEADERS_LOWER or name in filtered:
            continue
        if isinstance(value, str):
            filtered[name] = value
        elif isinstance(value, list) and all(isinstance(item, str) for item in value):
            filtered[name] = list(value)
        else:
            raise ProtocolError("header values must be strings or lists of strings")
    return filtered


def frame_error_response(code: str, message: object) -> tuple[int, str, str]:
    """Map a podium `error` frame to (status, client code, message) (§7.2).

    Only sent while no response headers have reached the client; unknown
    frame codes degrade to upstream_error/502. The caller renders the tuple
    with the uniform error shape.
    """
    status = FRAME_ERROR_STATUSES.get(code, 502)
    client_code = code if code in FRAME_ERROR_STATUSES else "upstream_error"
    text = message if isinstance(message, str) and message else "the proxied request failed"
    return status, client_code, text
