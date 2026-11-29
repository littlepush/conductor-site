"""Checks for files that must remain available in source and wheel builds."""

from __future__ import annotations

from importlib.resources import files
from pathlib import Path

SITE_FILES = (
    "activate.html",
    "assets/conductor-logo.png",
    "assets/task-execution.png",
    "assets/template-editor.png",
    "fonts/LICENSE-Inter.txt",
    "fonts/LICENSE-JetBrains-Mono.txt",
    "fonts/inter-latin-400-normal.woff2",
    "fonts/inter-latin-600-normal.woff2",
    "fonts/jetbrains-mono-latin-400-normal.woff2",
    "fonts/jetbrains-mono-latin-700-normal.woff2",
    "index.html",
    "login.html",
    "register.html",
    "services.html",
    "site.css",
    "site.js",
)


def test_site_files_are_package_resources() -> None:
    """Every site page, image, font, and font license is in the package."""
    site_root = files("conductor_service").joinpath("site")

    for relative_path in SITE_FILES:
        resource = site_root.joinpath(*relative_path.split("/"))
        assert resource.is_file(), relative_path
        assert resource.read_bytes(), relative_path


def test_repository_license_is_present() -> None:
    """The standalone repository carries the project license."""
    license_path = Path(__file__).parents[1] / "LICENSE"
    assert license_path.is_file()
    assert license_path.read_text(encoding="utf-8").startswith("MIT License\n")
