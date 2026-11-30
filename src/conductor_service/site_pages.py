"""Site pages module."""

from __future__ import annotations

import html
from pathlib import Path
from string import Template

from aiohttp import web

from conductor_service.external_providers import configured_provider
from conductor_service.keys import KEY_CONFIG
from conductor_service.security import is_urlsafe_token_32

SITE_DIR = Path(__file__).parent / "site"
APP_LOGIN_TEMPLATE = Template((SITE_DIR / "app-login.html").read_text(encoding="utf-8"))

# Page path -> the HTML file that renders it. The services and activate
# pages do their own session check in the browser and redirect to
# /login?next=... when the cookie is missing or expired (design doc §8).
PAGE_ROUTES: dict[str, str] = {
    "/": "index.html",
    "/login": "login.html",
    "/register": "register.html",
    "/services": "services.html",
    "/activate": "activate.html",
}


def _page_handler(filename: str):
    """The async handler for one page (a factory keeps the filename binding explicit)."""

    async def handler(request: web.Request) -> web.FileResponse:
        # no-cache: the pages are tiny and a fix must be visible on the next reload.
        response = web.FileResponse(SITE_DIR / filename)
        response.headers["Cache-Control"] = "no-cache"
        if filename == "login.html":
            response.headers["Referrer-Policy"] = "no-referrer"
        return response

    return handler


async def _app_login_page(request: web.Request) -> web.Response:
    """Show the App external-login confirmation page without starting authorization."""
    provider = configured_provider(request.app[KEY_CONFIG], request.match_info["provider"])
    if provider is None:
        return _app_login_error(404, "external sign-in provider is not enabled")

    query = request.rel_url.query
    state_values = query.getall("state", [])
    challenge_values = query.getall("code_challenge", [])
    if (
        len(query) != 2
        or len(state_values) != 1
        or len(challenge_values) != 1
        or not is_urlsafe_token_32(state_values[0])
        or not is_urlsafe_token_32(challenge_values[0])
    ):
        return _app_login_error(400, "state and code_challenge are required")

    body = APP_LOGIN_TEMPLATE.substitute(
        PROVIDER_ID=html.escape(provider.provider_id, quote=True),
        PROVIDER_NAME=html.escape(provider.display_name),
        APP_STATE=html.escape(state_values[0], quote=True),
        CODE_CHALLENGE=html.escape(challenge_values[0], quote=True),
    )
    response = web.Response(text=body, content_type="text/html")
    _set_app_login_headers(response)
    return response


def _app_login_error(status: int, message: str) -> web.Response:
    response = web.Response(status=status, text=message, content_type="text/plain")
    _set_app_login_headers(response)
    return response


def _set_app_login_headers(response: web.Response) -> None:
    response.headers.update(
        {
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "frame-ancestors 'none'",
        }
    )


# Media types of the site's own assets, served explicitly: the runtime's
# mime registry varies across Python versions and OS images (an older
# image answers application/octet-stream for .woff2 and .js), and a wrong
# type stops the browser from loading the stylesheet, the page script or
# the fonts. Anything outside this map falls back to the runtime's guess.
ASSET_CONTENT_TYPES = {
    ".css": "text/css",
    ".js": "text/javascript",
    ".png": "image/png",
    ".woff2": "font/woff2",
}


async def _site_asset(request: web.Request) -> web.FileResponse:
    """One /site/ asset (css, js, fonts); aiohttp's static route does the rest of the work."""
    tail = request.match_info["tail"]
    target = (SITE_DIR / tail).resolve()
    if SITE_DIR.resolve() not in target.parents:
        raise web.HTTPNotFound()
    if not target.is_file():
        raise web.HTTPNotFound()
    response = web.FileResponse(target)
    if explicit := ASSET_CONTENT_TYPES.get(target.suffix.lower()):
        response.content_type = explicit
    response.headers["Cache-Control"] = "no-cache"
    return response


def register_site_routes(app: web.Application) -> None:
    """Add the site pages and their asset prefix."""
    router = app.router
    for path, filename in PAGE_ROUTES.items():
        router.add_get(path, _page_handler(filename))
    router.add_get("/app-login/{provider}", _app_login_page)
    router.add_get("/site/{tail:.*}", _site_asset)
