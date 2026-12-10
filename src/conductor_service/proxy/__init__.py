"""The conductor proxy package: the `/connect/v1` tunnel and the
`/p/{service_id}` forwarding routes (design doc §4, §7).

`register_proxy_routes` is called from `server.create_app`; the protocol,
tunnel and handlers modules own the wire contract, the podium-facing
session and the client-facing routes respectively.

Usage examples:
    from conductor_service.proxy import register_proxy_routes
    register_proxy_routes(app)
"""

from __future__ import annotations

from conductor_service.proxy.handlers import (
    KEY_TEAM_RUNTIME_PROXY,
    TeamRuntimeProxy,
    register_proxy_routes,
)

__all__ = ["KEY_TEAM_RUNTIME_PROXY", "TeamRuntimeProxy", "register_proxy_routes"]
