"""In-memory registry of the services with a live outbound connection.

Online status lives in the connection, never in the database (design doc §5).
The ``/connect/v1`` endpoint (a later task of the plan) calls ``mark_online``
and ``mark_offline`` around a podium connection; the services listing reads
``is_online`` and device deletion calls ``disconnect`` to close a removed
service's connection immediately. The registry is purely in memory: after a
process restart every connection is gone by definition.

Usage examples:
    presence = ServicePresence()
    presence.mark_online(service_id, ws)      # connector handshake finished
    presence.is_online(service_id)            # True
    await presence.disconnect(service_id)     # device or account removed it
"""

from __future__ import annotations

from aiohttp import web


class ServicePresence:
    """Tracks which service ids currently hold a live podium connection."""

    def __init__(self) -> None:
        self._connections: dict[str, web.WebSocketResponse] = {}

    def mark_online(
        self, service_id: str, connection: web.WebSocketResponse
    ) -> web.WebSocketResponse | None:
        """Register a live connection; a new connection for the same service replaces the old one (design doc §7.1).

        Returns the connection it replaced (None when the service had no live
        connection). The caller closes the replaced connection; the old
        session's cleanup calls mark_offline with its own socket, which the
        identity check below ignores.
        """
        replaced = self._connections.get(service_id)
        self._connections[service_id] = connection
        return replaced

    def mark_offline(self, service_id: str, connection: web.WebSocketResponse) -> None:
        """Drop the registration, but only if this exact connection is still the registered one.

        An old connection closing while a replacement is already registered
        must not mark the fresh connection offline.
        """
        if self._connections.get(service_id) is connection:
            del self._connections[service_id]

    def is_online(self, service_id: str) -> bool:
        return service_id in self._connections

    async def disconnect(self, service_id: str) -> None:
        """Close and forget the service's connection (device deleted, design doc §4)."""
        connection = self._connections.pop(service_id, None)
        if connection is not None and not connection.closed:
            await connection.close()
