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
from datetime import UTC, datetime

import asyncpg

from conductor_service import __version__
from conductor_service.config import load_config
from conductor_service.db import Database, DatabaseSchemaError
from conductor_service.server import serve
from conductor_service.site_admin import create_admin_token, new_admin_token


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


def _admin_token_main(argv: list[str]) -> int:
    """Create one site admin token and print its plaintext value exactly once."""
    parser = argparse.ArgumentParser(
        prog="conductor-service admin-token",
        description="Manage site administration tokens",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    create_parser = subparsers.add_parser("create", help="create a new admin token")
    create_parser.add_argument("--label", required=True, help="token label, 1 to 80 characters")
    args = parser.parse_args(argv)
    try:
        config = load_config()
    except (ValueError, TypeError) as exc:
        print(f"conductor-service: configuration error: {exc}", file=sys.stderr)
        return 2
    try:
        token_id, plaintext = asyncio.run(_create_admin_token(config.database_url, args.label))
    except ValueError as exc:
        print(f"conductor-service: {exc}", file=sys.stderr)
        return 2
    except DatabaseSchemaError as exc:
        print(f"conductor-service: {exc}", file=sys.stderr)
        return 1
    except asyncpg.PostgresError:
        print(
            "conductor-service: database connection or initialization failed",
            file=sys.stderr,
        )
        return 1
    print(f"admin token id: {token_id}")
    print(f"admin token (shown once): {plaintext}")
    return 0


async def _create_admin_token(database_url: str, label: str) -> tuple[str, str]:
    database = Database(database_url)
    await database.connect()
    try:
        await database.init_schema()
        token_id, plaintext = new_admin_token()
        await create_admin_token(database, token_id, label, plaintext, datetime.now(UTC))
        return token_id, plaintext
    finally:
        await database.close()


def main(argv: list[str] | None = None) -> int:
    """Parse flags, merge configuration, run the service. Returns the process exit code.

    Exit codes: 0 normal stop; 1 listener or database startup failure;
    2 configuration error.
    """
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == "admin-token":
        return _admin_token_main(arguments[1:])
    args = build_parser().parse_args(arguments)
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
