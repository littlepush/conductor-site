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
from conductor_service.api.enterprise import register_enterprise_routes
from conductor_service.api.site_admin import register_site_admin_routes
from conductor_service.api.external_auth import (
    EXTERNAL_AUTH_PREFIX,
    enabled_provider_public_info,
    register_external_auth_routes,
)
from conductor_service.api.service_tokens import (
    handle_create_client_token,
    handle_create_reverse_token,
)
from conductor_service.api.services import handle_delete_device, handle_list_services
from conductor_service.api.tokens import (
    handle_create_app_token,
    handle_delete_current_app_token,
    handle_exchange_app_login_code,
)
from conductor_service.keys import KEY_CONFIG

API_PREFIX = "/api/conductor"


async def handle_status(request: web.Request) -> web.Response:
    """GET /status: report process status and enabled web sign-in methods."""
    login_methods = [
        {
            "id": "password",
            "flow": "password",
            "display_name": "Email and password",
            "start_path": f"{API_PREFIX}/login",
        }
    ]
    for provider in enabled_provider_public_info(request.app[KEY_CONFIG]):
        provider_id = provider["id"]
        login_methods.append(
            {
                "id": provider_id,
                "flow": "browser_redirect",
                "display_name": provider["display_name"],
                "start_path": f"{EXTERNAL_AUTH_PREFIX}/{provider_id}/start",
            }
        )
    response = web.json_response({"status": "ok", "login_methods": login_methods})
    response.headers["Cache-Control"] = "no-store"
    return response


def register_api_routes(app: web.Application) -> None:
    """Add every account API route (the static ones before the dynamic catch-all)."""
    router = app.router
    router.add_get(f"{API_PREFIX}/status", handle_status)
    router.add_post(f"{API_PREFIX}/register", handle_register)
    router.add_post(f"{API_PREFIX}/login", handle_login)
    router.add_post(f"{API_PREFIX}/logout", handle_logout)
    router.add_get(f"{API_PREFIX}/me", handle_me)
    router.add_get(f"{API_PREFIX}/services", handle_list_services)
    router.add_post(f"{API_PREFIX}/reverse-tokens", handle_create_reverse_token)
    router.add_post(
        f"{API_PREFIX}/services/{{service_id}}/client-tokens", handle_create_client_token
    )
    router.add_post(f"{API_PREFIX}/app-tokens", handle_create_app_token)
    router.add_post(f"{API_PREFIX}/app-tokens/exchange", handle_exchange_app_login_code)
    router.add_delete(f"{API_PREFIX}/app-tokens/current", handle_delete_current_app_token)
    router.add_post(f"{API_PREFIX}/device-codes/approve", handle_approve_device_code)
    router.add_post(f"{API_PREFIX}/device-codes/poll", handle_poll_device_code)
    router.add_post(f"{API_PREFIX}/device-codes", handle_create_device_code)
    router.add_get(f"{API_PREFIX}/device-codes/{{user_code}}", handle_device_code_info)
    router.add_delete(f"{API_PREFIX}/devices/{{device_id}}", handle_delete_device)
    register_enterprise_routes(app)
    register_site_admin_routes(app)
    register_external_auth_routes(app)
