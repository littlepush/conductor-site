"""The command-line entry of the conductor service (python -m conductor_service / conductor-service).

Flags override nothing: environment variables (``CONDUCTOR_SERVICE_*``) and
defaults fill whatever the flags leave out, so the same command works in a
local checkout and a deployed host.

Usage examples:
    conductor-service
    conductor-service --port 8420 --home /tmp/conductor-service-dev
    conductor-service --public-url https://conductor.example.com
"""

from __future__ import annotations

import argparse
import asyncio
import sqlite3
import sys

from conductor_service import __version__
from conductor_service.config import load_config
from conductor_service.db import SchemaTooNewError
from conductor_service.server import serve
from conductor_service.upgrade import UpgradeVerificationError


def build_parser() -> argparse.ArgumentParser:
    """The CLI surface: bind address, data directory and public origin."""
    parser = argparse.ArgumentParser(
        prog="conductor-service",
        description="Account, service registry and outbound proxy coordination service for podium",
    )
    parser.add_argument(
        "--host", help="bind address (default: CONDUCTOR_SERVICE_HOST or 127.0.0.1)"
    )
    parser.add_argument(
        "--port", type=int, help="bind port (default: CONDUCTOR_SERVICE_PORT or 8420)"
    )
    parser.add_argument(
        "--home",
        help="data directory holding the database (default: ~/.local/share/conductor-service)",
    )
    parser.add_argument(
        "--public-url", help="public HTTPS origin of this site (default: http://127.0.0.1:<port>)"
    )
    parser.add_argument("--version", action="version", version=f"conductor-service {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Parse flags, merge configuration, run the service. Returns the process exit code.

    Exit codes: 0 normal stop; 1 startup failure (port, database, migration —
    a failed migration leaves the database unchanged); 2 configuration error;
    3 the upgraded startup did not complete (a failed post-upgrade check, or
    the service address could not open afterwards) — the service has already
    restored the pre-upgrade database backup, and the upgrade procedure must
    restore the previous program files before starting it again (design doc
    §9).
    """
    args = build_parser().parse_args(argv)
    try:
        config = load_config(
            cli_home=args.home,
            cli_host=args.host,
            cli_port=args.port,
            cli_public_url=args.public_url,
        )
    except (ValueError, TypeError) as exc:
        print(f"conductor-service: configuration error: {exc}", file=sys.stderr)
        return 2
    try:
        asyncio.run(serve(config))
    except KeyboardInterrupt:
        pass
    except OSError as exc:  # common cases: port already in use / address not bindable
        print(f"conductor-service: failed to start: {exc}", file=sys.stderr)
        return 1
    except SchemaTooNewError as exc:
        # The database was written by a newer program (design doc §9).
        print(f"conductor-service: {exc}", file=sys.stderr)
        return 1
    except UpgradeVerificationError as exc:
        # The pre-upgrade database backup is already restored at this point;
        # exit code 3 is the handover signal for the upgrade procedure to
        # restore the previous program files, after which the old version
        # runs against the restored file.
        print(f"conductor-service: {exc}", file=sys.stderr)
        print(
            "conductor-service: the pre-upgrade database backup has been restored;"
            " restore the previous program files before starting the service again",
            file=sys.stderr,
        )
        return 3
    except sqlite3.Error as exc:
        # A failed migration leaves the database at its old version inside the
        # rolled-back transaction; this program does not start (design doc §9).
        print(f"conductor-service: database error: {exc}", file=sys.stderr)
        return 1
    return 0
