"""Route registration for the conductor service account APIs (design doc §6).

The handler modules own their endpoints; this package only assembles them so
``server.create_app`` has one import. Static segments are registered before
the dynamic ``{user_code}`` route because aiohttp matches resources in
registration order.

Usage examples:
    register_api_routes(app)
"""

from __future__ import annotations

from aiohttp import web

from conductor_service.api.accounts import (
    handle_login,
    handle_logout,
    handle_me,
    handle_register,
)
from conductor_service.api.device_auth import (
    handle_approve_device_code,
    handle_create_device_code,
    handle_device_code_info,
    handle_poll_device_code,
)
from conductor_service.api.external_auth import register_external_auth_routes
from conductor_service.api.services import handle_delete_device, handle_list_services
from conductor_service.api.tokens import (
    handle_create_app_token,
    handle_delete_current_app_token,
)

API_PREFIX = "/api/conductor"


def register_api_routes(app: web.Application) -> None:
    """Add every account API route (the static ones before the dynamic catch-all)."""
    router = app.router
    router.add_post(f"{API_PREFIX}/register", handle_register)
    router.add_post(f"{API_PREFIX}/login", handle_login)
    router.add_post(f"{API_PREFIX}/logout", handle_logout)
    router.add_get(f"{API_PREFIX}/me", handle_me)
    router.add_get(f"{API_PREFIX}/services", handle_list_services)
    router.add_post(f"{API_PREFIX}/app-tokens", handle_create_app_token)
    router.add_delete(f"{API_PREFIX}/app-tokens/current", handle_delete_current_app_token)
    router.add_post(f"{API_PREFIX}/device-codes/approve", handle_approve_device_code)
    router.add_post(f"{API_PREFIX}/device-codes/poll", handle_poll_device_code)
    router.add_post(f"{API_PREFIX}/device-codes", handle_create_device_code)
    router.add_get(f"{API_PREFIX}/device-codes/{{user_code}}", handle_device_code_info)
    router.add_delete(f"{API_PREFIX}/devices/{{device_id}}", handle_delete_device)
    register_external_auth_routes(app)
