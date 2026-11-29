"""The command-line entry of the conductor service (python -m conductor_service / conductor-service).

Flags override nothing: environment variables (``CONDUCTOR_SERVICE_*``) and
defaults fill whatever the flags leave out, so the same command works in a
local checkout and a deployed host.

Usage examples:
    conductor-service
    conductor-service --public-url https://conductor.example.com
"""

from __future__ import annotations

import argparse
import asyncio
import sys

import asyncpg

from conductor_service import __version__
from conductor_service.config import load_config
from conductor_service.db import DatabaseSchemaError
from conductor_service.server import serve


def build_parser() -> argparse.ArgumentParser:
    """The CLI surface: bind address and public origin."""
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
        "--public-url", help="public HTTPS origin of this site (default: http://127.0.0.1:<port>)"
    )
    parser.add_argument("--version", action="version", version=f"conductor-service {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Parse flags, merge configuration, run the service. Returns the process exit code.

    Exit codes: 0 normal stop; 1 listener or database startup failure;
    2 configuration error.
    """
    args = build_parser().parse_args(argv)
    try:
        config = load_config(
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
    except DatabaseSchemaError as exc:
        print(f"conductor-service: {exc}", file=sys.stderr)
        return 1
    except asyncpg.PostgresError:
        print(
            "conductor-service: database connection or initialization failed",
            file=sys.stderr,
        )
        return 1
    return 0
