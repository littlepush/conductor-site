"""Shared pytest configuration for the standalone service repository."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest


def pytest_configure(config: pytest.Config) -> None:
    """Place pytest temporary files under the shared agent temporary directory."""
    if config.option.basetemp is not None:
        return
    root = Path.home() / ".agents" / "tmp"
    root.mkdir(parents=True, exist_ok=True)
    run_directory = tempfile.TemporaryDirectory(
        prefix="conductor-site-pytest-",
        dir=root,
    )
    config.add_cleanup(run_directory.cleanup)
    config.option.basetemp = Path(run_directory.name) / "pytest"
