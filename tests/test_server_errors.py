"""Server error-path tests (design doc §4, §6, §9): the uniform 500 shape and
log-safe request paths — credentials never enter logs, so the device-code
path segment and any query string are redacted before logging.
"""

from __future__ import annotations

import logging

import pytest
from aiohttp.test_utils import TestClient, TestServer

import conductor_service.api as api_module
from conductor_service.server import create_app, redact_path_for_logs


def test_redact_path_for_logs_redacts_user_code_segment() -> None:
    """The confirmation-page path loses its user code (design doc §6: credentials never enter logs)."""
    assert redact_path_for_logs("/api/conductor/device-codes/AB3DEFGH") == (
        "/api/conductor/device-codes/{redacted}"
    )
    assert redact_path_for_logs("/api/conductor/device-codes") == "/api/conductor/device-codes"


def test_redact_path_for_logs_drops_query_strings() -> None:
    """Query strings never reach the log line (the future /activate?code=... page included)."""
    assert redact_path_for_logs("/activate?code=AB3DEFGH") == "/activate"
    assert redact_path_for_logs("/api/conductor/services?limit=5") == "/api/conductor/services"


def test_redact_path_for_logs_keeps_structural_paths() -> None:
    """Ordinary paths stay readable for debugging."""
    assert redact_path_for_logs("/api/conductor/me") == "/api/conductor/me"
    assert redact_path_for_logs("/api/conductor/devices/5f0c1e2a-3") == (
        "/api/conductor/devices/5f0c1e2a-3"
    )


@pytest.mark.asyncio
async def test_handler_exception_returns_500_and_never_logs_codes(
    service_config, monkeypatch, caplog
) -> None:
    """A handler crash answers the uniform 500 shape and logs the redacted path only."""

    async def broken(request):
        raise RuntimeError("simulated handler crash")

    monkeypatch.setattr(api_module, "handle_device_code_info", broken)
    caplog.set_level(logging.ERROR, logger="conductor_service.server")
    async with TestClient(TestServer(create_app(service_config))) as test_client:
        response = await test_client.get("/api/conductor/device-codes/AB3DEFGH")
        assert response.status == 500
        body = await response.json()
    assert body["error"]["code"] == "internal_error"
    messages = [record.getMessage() for record in caplog.records]
    assert any("/api/conductor/device-codes/{redacted}" in message for message in messages)
    assert all("AB3DEFGH" not in message for message in messages)
