"""Unit tests of the conductor-side tunnel wire contract (design doc §4, §7.2)."""

from __future__ import annotations

import json
import struct

import pytest

from conductor_service.proxy.protocol import (
    HEADER_MAX_BYTES,
    HTTP_DATA_MAX_BYTES,
    PROTOCOL_VERSION,
    ProtocolError,
    decode_frame,
    encode_frame,
    filter_response_headers,
    frame_error_response,
    raw_path_problem,
    strip_token_query,
    validate_forwarded_method,
    validate_hello_limit,
    validate_local_http_path,
    validate_local_ws_path,
)


class TestFrameCodec:
    def test_round_trip(self) -> None:
        header = {"v": 1, "id": "req-1", "type": "request_start", "method": "GET"}
        message = encode_frame(header, b"payload")
        (header_len,) = struct.unpack(">I", message[:4])
        assert header_len == len(message) - 4 - len(b"payload")
        decoded, data = decode_frame(message)
        assert decoded == header
        assert data == b"payload"

    def test_rejects_oversized_header(self) -> None:
        with pytest.raises(ProtocolError):
            encode_frame({"v": 1, "id": "a", "type": "x", "pad": "x" * HEADER_MAX_BYTES})

    def test_decode_rejects_oversized_header_length(self) -> None:
        message = struct.pack(">I", HEADER_MAX_BYTES + 1) + b"{}"
        with pytest.raises(ProtocolError):
            decode_frame(message)

    def test_decode_rejects_truncated_frames(self) -> None:
        with pytest.raises(ProtocolError):
            decode_frame(b"\x00")
        header = encode_frame({"v": 1, "id": "a", "type": "x"})
        with pytest.raises(ProtocolError):
            decode_frame(header[:-1])

    def test_decode_rejects_non_json_and_non_object(self) -> None:
        header_len = struct.pack(">I", 2)
        with pytest.raises(ProtocolError):
            decode_frame(header_len + b"no")
        with pytest.raises(ProtocolError):
            decode_frame(header_len + b"[]")

    def test_decode_rejects_wrong_version_and_missing_fields(self) -> None:
        def raw(header: dict) -> bytes:
            body = json.dumps(header).encode("utf-8")
            return struct.pack(">I", len(body)) + body

        with pytest.raises(ProtocolError):
            decode_frame(raw({"v": 2, "id": "a", "type": "x"}))
        with pytest.raises(ProtocolError):
            decode_frame(raw({"v": 1, "type": "x"}))
        with pytest.raises(ProtocolError):
            decode_frame(raw({"v": 1, "id": "a"}))

    def test_data_section_limit_is_exported(self) -> None:
        # The podium side and the conductor side must agree on 1 MiB.
        assert HTTP_DATA_MAX_BYTES == 1024 * 1024
        assert PROTOCOL_VERSION == 1


class TestTokenQueryStrip:
    def test_removes_token_parameters(self) -> None:
        assert strip_token_query("a=1&token=secret&b=2") == "a=1&b=2"
        assert strip_token_query("token=secret") == ""

    def test_removes_encoded_token_keys(self) -> None:
        assert strip_token_query("a=1&%74oken=x") == "a=1"

    def test_keeps_other_parameters_in_order(self) -> None:
        assert strip_token_query("b=2&a=1&c=3") == "b=2&a=1&c=3"

    def test_keeps_non_token_names_containing_token(self) -> None:
        assert strip_token_query("tokens=1&tokenize=2") == "tokens=1&tokenize=2"

    def test_empty_query(self) -> None:
        assert strip_token_query("") == ""


class TestHelloLimit:
    def test_accepts_none_and_positive_ints(self) -> None:
        assert validate_hello_limit(None) is None
        assert validate_hello_limit(1) == 1
        assert validate_hello_limit(16 * 1024 * 1024) == 16 * 1024 * 1024

    @pytest.mark.parametrize("value", [0, -1, 1.5, True, False, "16", [16]])
    def test_rejects_everything_else(self, value: object) -> None:
        with pytest.raises(ProtocolError):
            validate_hello_limit(value)


class TestRawPathRules:
    @pytest.mark.parametrize(
        "path",
        [
            "/p/x/api/sessions",
            "/p/x/api/sessions/",
            "/p/x/web/",
            "/p/x/web/asset%20name.png",
            "/p/x/api/pods%7E1",
        ],
    )
    def test_accepts_ordinary_paths(self, path: str) -> None:
        assert raw_path_problem(path) is None

    @pytest.mark.parametrize(
        "path",
        [
            "/p/x/api/a%2Fb",  # encoded slash
            "/p/x/api/a%5Cb",  # encoded backslash
            "/p/x/api/a\\b",  # literal backslash
            "/p/x/api//b",  # empty segment
            "/p/x/api/./b",  # dot segment
            "/p/x/api/../b",
            "/p/x/api/%2e%2e/b",  # encoded dot segment
            "/p/x/api/.%2e/b",  # mixed dot segment
            "/p//x/api/b",
        ],
    )
    def test_rejects_path_trickery(self, path: str) -> None:
        assert raw_path_problem(path) is not None

    def test_double_encoded_forms_stay_inert(self) -> None:
        # %252F decodes to the literal text "%2F", not to a slash; the
        # connector re-encodes `%` when building the local URL, so this is
        # a plain (weird) file name and not path traversal.
        assert raw_path_problem("/p/x/api/a%252Fb") is None

    def test_query_values_are_not_path_checked(self) -> None:
        """§4 restricts path segments; query values may hold any characters."""
        for target in (
            "/p/x/api/a?u=//evil.example",
            "/p/x/api/a?u=%2Fb",
            "/p/x/api/a?q=a%5Cb",
            "/p/x/api/a?q=a\\b",
            "/p/x/api/a?u=../..",
            "/p/x/api/a",
        ):
            assert raw_path_problem(target) is None, target


class TestLocalPathRules:
    def test_allows_public_api_and_web_paths(self) -> None:
        assert validate_local_http_path("/api/sessions") == "/api/sessions"
        assert validate_local_http_path("/api/") == "/api/"  # empty tail; the local server 404s it
        assert validate_local_http_path("/web/") == "/web/"
        assert validate_local_http_path("/web") == "/web"
        assert validate_local_http_path("/web/app.js") == "/web/app.js"

    @pytest.mark.parametrize(
        "path",
        [
            "/api/internal/execute",
            "/api/conductor/account",
            "/ws/client",
            "/anything",
            "api/sessions",
            "",
            "/api",
        ],
    )
    def test_rejects_disallowed_paths(self, path: str) -> None:
        with pytest.raises(ProtocolError):
            validate_local_http_path(path)

    def test_rejects_backslash_and_dot_segments(self) -> None:
        for path in ("/api/a\\b", "/api//b", "/api/./b", "/api/../b"):
            with pytest.raises(ProtocolError):
                validate_local_http_path(path)


class TestLocalWsPathRules:
    def test_allows_the_two_client_sockets(self) -> None:
        assert validate_local_ws_path("/ws/client") == "/ws/client"
        assert validate_local_ws_path("/ws/terminal") == "/ws/terminal"

    @pytest.mark.parametrize("path", ["/ws/baton", "/ws/other", "/api/sessions", "/ws/"])
    def test_rejects_everything_else(self, path: str) -> None:
        with pytest.raises(ProtocolError):
            validate_local_ws_path(path)


class TestMethodRules:
    def test_allows_public_api_methods(self) -> None:
        for method in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"):
            assert validate_forwarded_method(method, "/api/x") == method

    def test_static_files_take_get_head_only(self) -> None:
        assert validate_forwarded_method("GET", "/web/") == "GET"
        assert validate_forwarded_method("HEAD", "/web/") == "HEAD"
        with pytest.raises(ProtocolError):
            validate_forwarded_method("POST", "/web/")

    @pytest.mark.parametrize("method", ["OPTIONS", "TRACE", "CONNECT", ""])
    def test_rejects_unknown_methods(self, method: str) -> None:
        with pytest.raises(ProtocolError):
            validate_forwarded_method(method, "/api/x")


class TestResponseHeaderFilter:
    def test_whitelist_applies_case_insensitively(self) -> None:
        filtered = filter_response_headers(
            {"content-type": "text/html", "Set-Cookie": "a=b", "Connection": "close"}
        )
        assert filtered == {"content-type": "text/html"}

    def test_repeated_fields_keep_their_order(self) -> None:
        filtered = filter_response_headers({"ETag": ['"a"', '"b"']})
        assert filtered == {"ETag": ['"a"', '"b"']}

    def test_content_length_is_never_forwarded(self) -> None:
        filtered = filter_response_headers({"Content-Length": "5"})
        assert filtered == {}

    def test_rejects_wrong_shapes(self) -> None:
        with pytest.raises(ProtocolError):
            filter_response_headers(["not", "an object"])
        with pytest.raises(ProtocolError):
            filter_response_headers({"ETag": {"nested": "object"}})
        with pytest.raises(ProtocolError):
            filter_response_headers({"ETag": [1, 2]})


class TestFrameErrorMapping:
    def test_design_doc_mapping(self) -> None:
        assert frame_error_response("busy", "m") == (503, "busy", "m")
        assert frame_error_response("upstream_timeout", "m") == (504, "upstream_timeout", "m")
        assert frame_error_response("upstream_error", "m") == (502, "upstream_error", "m")
        assert frame_error_response("protocol_error", "m") == (502, "protocol_error", "m")
        assert frame_error_response("service_offline", "m") == (503, "service_offline", "m")

    def test_unknown_codes_degrade_to_upstream_error(self) -> None:
        status, code, _message = frame_error_response("mystery", "")
        assert (status, code) == (502, "upstream_error")

    def test_empty_messages_get_a_fallback(self) -> None:
        _status, _code, message = frame_error_response("busy", "")
        assert message
