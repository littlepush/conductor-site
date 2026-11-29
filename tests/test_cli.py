"""Command-line startup tests for PostgreSQL configuration and failures."""

from __future__ import annotations

import socket

from conductor_service.cli import main
from conductor_service.config import ENV_DATABASE_URL


def test_unavailable_database_exits_without_printing_credentials(monkeypatch, capsys) -> None:
    """A refused PostgreSQL connection returns exit code 1 and hides the URL secret."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = int(listener.getsockname()[1])
    password = "private-test-password"
    monkeypatch.setenv(
        ENV_DATABASE_URL,
        f"postgresql://test:{password}@127.0.0.1:{port}/missing",
    )
    assert main(["--port", "0"]) == 1
    assert password not in capsys.readouterr().err
