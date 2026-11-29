"""Unattended upgrade behavior (design doc §9): what a startup does when the
database schema moves forward, and the automatic checks that decide whether
the new version may keep running.

Startup order for an upgrade (the recorded schema version sits below the
program's supported one):

    1. ``db.init_schema`` backs the database file up to ``<db>.pre-upgrade``;
    2. the migration statements run inside one transaction — a failure stops
       the startup and leaves the database untouched (no service starts);
    3. ``verify_upgraded_service`` runs against the live service; a failure
       stops the process, ``restore_database_backup`` puts the pre-upgrade
       file back, and the previous program version can run again.

The checks cover the §9 list: the database version, the account login path,
service ownership, a real `/connect/v1` handshake, and proxied HTTP and
WebSocket. The stored-data checks read the shapes the login and handshake
paths rely on. The accounted checks walk a short-lived account through the
real public APIs — register, sign in, authorize a device — and act as the
far end of the tunnel to answer one proxied HTTP request and one proxied
WebSocket exchange, then remove everything they created. The unauthenticated
checks pin the documented answers of the public paths. On success the
backup file stays in place as the rollback point for a downgrade.

Usage examples:
    info = UpgradeInfo(previous_version=1, backup_path=path)
    if info.requires_verification:
        await verify_upgraded_service(db_path, db, base_url, public_url)
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import secrets
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import aiohttp

from conductor_service import db as db_mod
from conductor_service.db import Database, read_schema_version
from conductor_service.proxy.protocol import (
    CONNECTION_ID,
    PROTOCOL_VERSION,
    decode_frame,
    encode_frame,
)

logger = logging.getLogger(__name__)

# Storage shapes of design doc §5 that the login and handshake paths rely on.
SCRYPT_SALT_BYTES = 16
SHA256_DIGEST_BYTES = 32

# The browser session cookie of design doc §4 (a stable protocol constant).
_SESSION_COOKIE_NAME = "conductor_session"

# Every wait in the accounted flow is bounded: a hung check must stop the
# upgrade with a clear failure, not hang the startup.
_FLOW_TIMEOUT_SECONDS = 10.0

# The body the accounted checks answer a proxied HTTP request with, and the
# text they echo through the proxied WebSocket.
_VERIFY_BODY = b'{"upgrade-verification": "ok"}'
_VERIFY_TEXT = "upgrade-verification-echo"


@dataclass(frozen=True)
class UpgradeInfo:
    """What this startup did to the database schema (set by the persistence context)."""

    previous_version: int | None
    backup_path: Path | None

    @property
    def requires_verification(self) -> bool:
        """True when this startup moved the schema forward (an upgrade happened)."""
        return self.backup_path is not None


class UpgradeVerificationError(RuntimeError):
    """The upgraded startup did not complete; the process must stop and restore the backup.

    This covers a failed post-upgrade check and a real service address that
    could not open after the checks passed: both leave the database at the
    new version, which the previous program version cannot read, so both end
    in the same stop-and-restore. ``failures`` lists every failed check, so
    one upgrade attempt reports all of its problems instead of only the
    first.
    """

    def __init__(self, failures: list[str]) -> None:
        self.failures = failures
        super().__init__("the upgrade did not complete: " + "; ".join(failures))


async def verify_upgraded_service(
    db_path: Path, db: Database, base_url: str, public_url: str
) -> None:
    """Run the automatic post-upgrade checks (design doc §9); raises UpgradeVerificationError.

    ``base_url`` is the loopback address this process answers on (the bound
    host and port, not the public origin); ``public_url`` is the site origin
    the Origin checks compare against. Every check collects a failure
    message; all of them run before the error is raised.
    """
    failures: list[str] = []
    version = await read_schema_version(db_path)
    if version != db_mod.SCHEMA_VERSION:
        failures.append(
            f"the database schema version is {version},"
            f" this program supports {db_mod.SCHEMA_VERSION}"
        )
    failures.extend(await _data_integrity_failures(db))
    failures.extend(await _unauthenticated_surface_failures(db, base_url))
    failures.extend(await _accounted_flow_failures(db, base_url, public_url))
    if failures:
        raise UpgradeVerificationError(failures)


async def _data_integrity_failures(db: Database) -> list[str]:
    """Stored-row checks for everything the account login and device handshakes read."""
    failures: list[str] = []
    conn = db.connection
    async with conn.execute(
        "SELECT s.id FROM services s"
        " LEFT JOIN users u ON s.user_id = u.id"
        " LEFT JOIN devices d ON s.device_id = d.id"
        " WHERE u.id IS NULL OR d.id IS NULL LIMIT 5"
    ) as cursor:
        for row in await cursor.fetchall():
            failures.append(f"service {row[0]} points to a missing account or device")
    async with conn.execute(
        "SELECT s.id FROM services s"
        " JOIN devices d ON s.device_id = d.id"
        " WHERE s.user_id != d.user_id LIMIT 5"
    ) as cursor:
        for row in await cursor.fetchall():
            failures.append(f"service {row[0]} belongs to a different account than its device")
    async with conn.execute(
        "SELECT d.id FROM devices d"
        " LEFT JOIN users u ON d.user_id = u.id"
        " WHERE u.id IS NULL LIMIT 5"
    ) as cursor:
        for row in await cursor.fetchall():
            failures.append(f"device {row[0]} points to a missing account")
    async with conn.execute(
        "SELECT id FROM users WHERE LENGTH(password_salt) != ? OR LENGTH(password_hash) != ?"
        " LIMIT 5",
        (SCRYPT_SALT_BYTES, SHA256_DIGEST_BYTES),
    ) as cursor:
        for row in await cursor.fetchall():
            failures.append(f"account {row[0]} stores a password digest of the wrong size")
    async with conn.execute(
        "SELECT id FROM devices WHERE LENGTH(token_hash) != ? LIMIT 5",
        (SHA256_DIGEST_BYTES,),
    ) as cursor:
        for row in await cursor.fetchall():
            failures.append(f"device {row[0]} stores a token digest of the wrong size")
    async with conn.execute(
        "SELECT id_hash FROM web_sessions WHERE LENGTH(id_hash) != ? LIMIT 5",
        (SHA256_DIGEST_BYTES,),
    ) as cursor:
        for _row in await cursor.fetchall():
            failures.append("a browser session stores a digest of the wrong size")
    async with conn.execute(
        "SELECT token_hash FROM app_tokens WHERE LENGTH(token_hash) != ? LIMIT 5",
        (SHA256_DIGEST_BYTES,),
    ) as cursor:
        for _row in await cursor.fetchall():
            failures.append("an app token stores a digest of the wrong size")
    return failures


async def _unauthenticated_surface_failures(db: Database, base_url: str) -> list[str]:
    """Live requests against this process: the documented unauthenticated answers.

    Only GET requests and one rejected handshake, so these checks carry no
    side effects on the request-limit counters (design doc §6 counts arriving
    requests on the state-changing endpoints, which they do not touch).
    """
    failures: list[str] = []
    probe_service_id = await _probe_service_id(db)
    checks: list[tuple[str, int]] = [
        ("/", 200),
        ("/api/conductor/me", 401),
        ("/api/conductor/services", 401),
        (f"/p/{probe_service_id}/web/", 401),
    ]
    async with aiohttp.ClientSession() as http:
        for path, expected in checks:
            async with http.get(base_url + path) as response:
                if response.status != expected:
                    failures.append(f"GET {path} answered {response.status} (expected {expected})")
        try:
            ws = await http.ws_connect(
                base_url + "/connect/v1",
                headers={"Authorization": "Bearer upgrade-verification-invalid-token"},
            )
        except aiohttp.WSServerHandshakeError as exc:
            if exc.status != 401:
                failures.append(
                    "the /connect/v1 handshake answered"
                    f" {exc.status} for an invalid device token (expected 401)"
                )
        else:
            failures.append("the /connect/v1 handshake accepted an invalid device token")
            await ws.close()
    return failures


async def _accounted_flow_failures(db: Database, base_url: str, public_url: str) -> list[str]:
    """A real account journey with the checks playing the podium side of the tunnel.

    The checks create a short-lived account through the public APIs, sign in
    with it (the real scrypt login path), authorize a device, open the tunnel
    with the resulting device token, answer one proxied HTTP request and one
    proxied WebSocket exchange over that tunnel, and remove everything they
    created afterwards. As a normal client they are subject to the request
    limits of design doc §6; an exhausted limit fails the check honestly.
    """
    email = f"upgrade-verification-{uuid.uuid4().hex[:12]}@verification.invalid"
    password = secrets.token_urlsafe(24)
    user_id: str | None = None
    cookie: str | None = None
    device_id: str | None = None
    http = aiohttp.ClientSession()
    try:
        try:
            user_id, cookie = await _register_and_login(http, base_url, email, password)
            device_id, device_token, service_id = await _authorize_device(
                http, base_url, public_url, cookie
            )
            await _exercise_tunnel(http, base_url, public_url, device_token, service_id, cookie)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            return [f"the accounted upgrade checks failed: {exc}"]
        return []
    finally:
        await _remove_verification_data(
            db, http, base_url, public_url, email, user_id, cookie, device_id
        )
        await http.close()


async def _expect_json(
    response: aiohttp.ClientResponse, expected: int, step: str
) -> dict[str, Any]:
    """The parsed JSON body of a response, or a clear failure naming the step."""
    if response.status != expected:
        raise RuntimeError(f"{step} answered {response.status} (expected {expected})")
    return await response.json()


def _cookie_header(cookie: str) -> dict[str, str]:
    """The browser session cookie header the accounted checks send."""
    return {"Cookie": f"{_SESSION_COOKIE_NAME}={cookie}"}


def _browser_headers(cookie: str, public_url: str) -> dict[str, str]:
    """Cookie plus the site Origin: cookie state changes must come from the site (§4)."""
    return {"Cookie": f"{_SESSION_COOKIE_NAME}={cookie}", "Origin": public_url}


async def _register_and_login(
    http: aiohttp.ClientSession, base_url: str, email: str, password: str
) -> tuple[str, str]:
    """Register the checks' short-lived account and sign in with it (§9: account login)."""
    response = await http.post(
        f"{base_url}/api/conductor/register", json={"email": email, "password": password}
    )
    body = await _expect_json(response, 201, "registering the verification account")
    user_id = body["user"]["id"]
    response = await http.post(
        f"{base_url}/api/conductor/login", json={"email": email, "password": password}
    )
    body = await _expect_json(response, 200, "signing in the verification account")
    morsel = response.cookies.get(_SESSION_COOKIE_NAME)
    if morsel is None:
        raise RuntimeError("signing in the verification account returned no session cookie")
    return user_id, morsel.value


async def _authorize_device(
    http: aiohttp.ClientSession, base_url: str, public_url: str, cookie: str
) -> tuple[str, str, str]:
    """Walk the device authorization journey; returns (device id, device token, service id)."""
    response = await http.post(
        f"{base_url}/api/conductor/device-codes", json={"device_name": "Upgrade verification"}
    )
    body = await _expect_json(response, 201, "creating the verification device code")
    response = await http.post(
        f"{base_url}/api/conductor/device-codes/approve",
        json={"user_code": body["user_code"]},
        headers=_browser_headers(cookie, public_url),
    )
    if response.status != 204:
        raise RuntimeError(
            f"approving the verification device code answered {response.status} (expected 204)"
        )
    response = await http.post(
        f"{base_url}/api/conductor/device-codes/poll", json={"device_code": body["device_code"]}
    )
    payload = await _expect_json(response, 200, "polling the verification device code")
    if payload.get("status") != "approved":
        raise RuntimeError("polling the verification device code did not reach approved")
    return payload["device_id"], payload["device_token"], payload["service_id"]


async def _exercise_tunnel(
    http: aiohttp.ClientSession,
    base_url: str,
    public_url: str,
    device_token: str,
    service_id: str,
    cookie: str,
) -> None:
    """Open the tunnel with the fresh device token and run both proxy round trips (§9)."""
    tunnel = await http.ws_connect(
        f"{base_url}/connect/v1", headers={"Authorization": f"Bearer {device_token}"}
    )
    try:
        await tunnel.send_bytes(
            encode_frame(
                {
                    "v": PROTOCOL_VERSION,
                    "id": CONNECTION_ID,
                    "type": "hello",
                    "websocket_max_message_bytes": None,
                }
            )
        )
        header, _data = await _receive_frame(tunnel)
        if (
            header.get("type") != "ready"
            or header.get("service_id") != service_id
            or header.get("protocol_version") != PROTOCOL_VERSION
        ):
            raise RuntimeError(
                "the tunnel handshake answered"
                f" {header.get('type')} for service {header.get('service_id')}"
                f" (expected ready for {service_id})"
            )
        await _self_play_http(tunnel, http, base_url, service_id, cookie)
        await _self_play_ws(tunnel, http, base_url, service_id, cookie, public_url)
    finally:
        with contextlib.suppress(Exception):
            await tunnel.close()


async def _self_play_http(
    tunnel: aiohttp.ClientWebSocketResponse,
    http: aiohttp.ClientSession,
    base_url: str,
    service_id: str,
    cookie: str,
) -> None:
    """One proxied HTTP request answered from the checks' own end of the tunnel."""
    request_task = asyncio.create_task(
        http.get(
            f"{base_url}/p/{service_id}/api/upgrade-verification",
            headers=_cookie_header(cookie),
        )
    )
    try:
        header, _data = await _receive_frame(tunnel)
        if header.get("type") != "request_start":
            raise RuntimeError(
                f"the proxied request started with {header.get('type')} where request_start was expected"
            )
        flow_id = header["id"]
        header, _data = await _receive_frame(tunnel)
        if header.get("type") != "request_end" or header.get("id") != flow_id:
            raise RuntimeError(
                "the proxied request body did not end where request_end was expected"
            )
        await tunnel.send_bytes(
            encode_frame(
                {
                    "v": PROTOCOL_VERSION,
                    "id": flow_id,
                    "type": "response_start",
                    "status": 200,
                    "headers": {"Content-Type": "application/json"},
                }
            )
        )
        await tunnel.send_bytes(
            encode_frame(
                {"v": PROTOCOL_VERSION, "id": flow_id, "type": "response_data"}, _VERIFY_BODY
            )
        )
        await tunnel.send_bytes(
            encode_frame({"v": PROTOCOL_VERSION, "id": flow_id, "type": "response_end"})
        )
        async with await asyncio.wait_for(request_task, _FLOW_TIMEOUT_SECONDS) as response:
            if response.status != 200:
                raise RuntimeError(
                    f"the proxied HTTP request answered {response.status} (expected 200)"
                )
            if await response.read() != _VERIFY_BODY:
                raise RuntimeError("the proxied HTTP response body did not survive the round trip")
    finally:
        if not request_task.done():
            request_task.cancel()


async def _self_play_ws(
    tunnel: aiohttp.ClientWebSocketResponse,
    http: aiohttp.ClientSession,
    base_url: str,
    service_id: str,
    cookie: str,
    public_url: str,
) -> None:
    """One proxied WebSocket exchange answered from the checks' own end of the tunnel."""
    connect_task = asyncio.create_task(
        http.ws_connect(
            f"{base_url}/p/{service_id}/ws/client",
            headers=_browser_headers(cookie, public_url),
        )
    )
    client_ws: aiohttp.ClientWebSocketResponse | None = None
    try:
        header, _data = await _receive_frame(tunnel)
        if header.get("type") != "ws_open":
            raise RuntimeError(
                f"the proxied websocket opened with {header.get('type')} where ws_open was expected"
            )
        flow_id = header["id"]
        await tunnel.send_bytes(
            encode_frame(
                {
                    "v": PROTOCOL_VERSION,
                    "id": flow_id,
                    "type": "ws_ready",
                    "status": 101,
                    "subprotocol": None,
                }
            )
        )
        client_ws = await asyncio.wait_for(connect_task, _FLOW_TIMEOUT_SECONDS)
        await client_ws.send_str(_VERIFY_TEXT)
        header, data = await _receive_frame(tunnel)
        if header.get("type") != "ws_data" or header.get("direction") != "to_podium":
            raise RuntimeError("the proxied websocket message did not reach the tunnel")
        if data.decode("utf-8") != _VERIFY_TEXT:
            raise RuntimeError("the proxied websocket message changed on the way to the tunnel")
        await tunnel.send_bytes(
            encode_frame(
                {
                    "v": PROTOCOL_VERSION,
                    "id": flow_id,
                    "type": "ws_data",
                    "opcode": "text",
                    "direction": "to_client",
                },
                data,
            )
        )
        reply = await asyncio.wait_for(client_ws.receive(), _FLOW_TIMEOUT_SECONDS)
        if reply.type != aiohttp.WSMsgType.TEXT or reply.data != _VERIFY_TEXT:
            raise RuntimeError("the proxied websocket message did not survive the round trip")
        await client_ws.close(code=1000)
        header, _data = await _receive_frame(tunnel)
        if header.get("type") != "ws_close":
            raise RuntimeError(
                f"the proxied websocket closed with {header.get('type')} where ws_close was expected"
            )
        await tunnel.send_bytes(
            encode_frame(
                {
                    "v": PROTOCOL_VERSION,
                    "id": flow_id,
                    "type": "ws_close",
                    "code": 1000,
                    "reason": "",
                }
            )
        )
    finally:
        if not connect_task.done():
            connect_task.cancel()
        if client_ws is not None:
            with contextlib.suppress(Exception):
                await client_ws.close()


async def _receive_frame(ws: aiohttp.ClientWebSocketResponse) -> tuple[dict[str, Any], bytes]:
    """The next tunnel protocol frame, or a clear failure when none arrives in time."""
    message = await asyncio.wait_for(ws.receive(), _FLOW_TIMEOUT_SECONDS)
    if message.type != aiohttp.WSMsgType.BINARY:
        raise RuntimeError(f"the tunnel sent {message.type} where a protocol frame was expected")
    return decode_frame(message.data)


async def _remove_verification_data(
    db: Database,
    http: aiohttp.ClientSession,
    base_url: str,
    public_url: str,
    email: str,
    user_id: str | None,
    cookie: str | None,
    device_id: str | None,
) -> None:
    """Remove everything the accounted checks created (best effort; logs, never raises).

    The device is removed through the API (which also closes the service and
    its tunnel), the browser session through logout, and the account itself
    through one direct delete whose cascades clear any leftover session or
    device rows. A failure here leaves the next verification run to try
    again; it never turns a passing upgrade into a failed one.
    """
    try:
        if cookie is not None:
            if device_id is not None:
                await http.delete(
                    f"{base_url}/api/conductor/devices/{device_id}",
                    headers=_browser_headers(cookie, public_url),
                )
            await http.post(f"{base_url}/api/conductor/logout", headers=_cookie_header(cookie))
        if user_id is not None:
            await db.connection.execute("DELETE FROM users WHERE id = ?", (user_id,))
    except Exception as exc:
        logger.warning("removing the verification account did not fully succeed: %s", exc)


async def _probe_service_id(db: Database) -> str:
    """A service id to probe the proxied path with (a stored one; a made-up UUID otherwise).

    The proxied path answers 401 before ownership either way (design doc §4);
    a stored id makes the check walk the same lookup the live site would.
    """
    async with db.connection.execute("SELECT id FROM services LIMIT 1") as cursor:
        row = await cursor.fetchone()
    return row[0] if row is not None else "00000000-0000-0000-0000-000000000000"
