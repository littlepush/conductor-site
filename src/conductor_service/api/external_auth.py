"""External provider discovery, authorization start and callback routes."""

from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass
from urllib.parse import urlencode

from aiohttp import web

from conductor_service.api.common import issue_web_session, peer_ip
from conductor_service.config import Config, same_origin
from conductor_service.errors import (
    bad_request,
    error_response,
    forbidden,
    not_found,
    too_many_requests,
)
from conductor_service.external_providers import (
    ExternalProvider,
    ExternalProviderError,
    configured_provider,
    pkce_challenge,
)
from conductor_service.ids import format_epoch, new_uuid, now_epoch, now_ts
from conductor_service.keys import KEY_CONFIG, KEY_RATE_LIMITER, KEY_STORE
from conductor_service.security import (
    hash_password,
    is_urlsafe_token_32,
    new_app_login_code,
    new_external_account_password,
    new_external_login_token,
    sha256_digest,
)

EXTERNAL_AUTH_PREFIX = "/api/conductor/auth"

_LOGIN_REQUEST_SECONDS = 600
_APP_LOGIN_CODE_SECONDS = 60
_APP_CALLBACK_URL = "cc.impush.conductor.cmajor:/signin"
_STATE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43}$")
_ACTIVATION_PATH_PATTERN = re.compile(r"^/activate\?code=[ABCDEFGHJKMNPQRSTUVWXYZ23456789]{8}$")


@dataclass(frozen=True)
class _StartRequest:
    """The validated website or App authorization start values."""

    next_path: str
    app_state: str | None = None
    app_code_challenge: str | None = None


def enabled_provider_public_info(config: Config) -> list[dict[str, str]]:
    """Return enabled provider ids and display names in public display order."""
    providers = []
    for provider_id in ("google", "github", "oidc"):
        provider = configured_provider(config, provider_id)
        if provider is not None:
            providers.append({"id": provider.provider_id, "display_name": provider.display_name})
    return providers


async def handle_providers(request: web.Request) -> web.Response:
    """GET /auth/providers: list enabled providers in display order."""
    providers = enabled_provider_public_info(request.app[KEY_CONFIG])
    return _no_store(web.json_response({"providers": providers}))


async def handle_start(request: web.Request) -> web.Response:
    """POST /auth/{provider}/start: create a bound request and authorization URL."""
    provider = _request_provider(request)
    if provider is None:
        return _no_store(not_found("external sign-in provider is not enabled"))
    config = request.app[KEY_CONFIG]
    origin = request.headers.get("Origin")
    if origin is None or not same_origin(origin, config.public_url):
        return _no_store(forbidden("external sign-in must start from the conductor site"))
    start_request = await _start_body(request)
    if start_request is None:
        return _no_store(
            bad_request("request must contain either optional next or an App state and challenge")
        )
    allowed, retry_after = await request.app[KEY_RATE_LIMITER].check("login_ip", peer_ip(request))
    if not allowed:
        return _no_store(too_many_requests(retry_after))

    state = new_external_login_token()
    browser_binding = new_external_login_token()
    verifier = new_external_login_token()
    nonce = None if provider.provider_id == "github" else new_external_login_token()
    try:
        authorization_url = await provider.authorization_url(
            state=state, challenge=pkce_challenge(verifier), nonce=nonce
        )
    except ExternalProviderError:
        return _no_store(
            error_response(502, "upstream_error", "external sign-in provider is unavailable")
        )

    now = now_epoch()
    await request.app[KEY_STORE].create_external_login_request(
        state_hash=sha256_digest(state),
        browser_hash=sha256_digest(browser_binding),
        provider=provider.provider_id,
        issuer=provider.issuer,
        client_id=provider.client_id,
        verifier=verifier,
        nonce=nonce,
        next_path=start_request.next_path,
        now=format_epoch(now),
        expires_at=format_epoch(now + _LOGIN_REQUEST_SECONDS),
        app_state=start_request.app_state,
        app_code_challenge=start_request.app_code_challenge,
    )
    response = web.json_response({"authorization_url": authorization_url})
    response.set_cookie(
        _login_cookie_name(state),
        browser_binding,
        path="/",
        secure=True,
        httponly=True,
        samesite="Lax",
        max_age=_LOGIN_REQUEST_SECONDS,
    )
    return _no_store(response)


async def handle_callback(request: web.Request) -> web.Response:
    """GET /auth/{provider}/callback: consume state and complete external sign-in."""
    provider = _request_provider(request)
    if provider is None:
        return _no_store(not_found("external sign-in provider is not enabled"))
    state = _single_nonempty_query(request, "state")
    if state is None or _STATE_PATTERN.fullmatch(state) is None:
        return _login_redirect("expired")
    cookie_name = _login_cookie_name(state)
    browser_binding = request.cookies.get(cookie_name)
    if browser_binding is None:
        return _login_redirect("expired")
    login_request = await request.app[KEY_STORE].consume_external_login_request(
        state_hash=sha256_digest(state),
        browser_hash=sha256_digest(browser_binding),
        provider=provider.provider_id,
        issuer=provider.issuer,
        client_id=provider.client_id,
        now=now_ts(),
    )
    if login_request is None:
        return _login_redirect("expired")

    code_values = request.rel_url.query.getall("code", [])
    error_values = request.rel_url.query.getall("error", [])
    code = code_values[0] if len(code_values) == 1 and code_values[0] else None
    provider_error = error_values[0] if len(error_values) == 1 and error_values[0] else None
    issuer_values = request.rel_url.query.getall("iss", [])
    malformed = (
        len(code_values) > 1 or len(error_values) > 1 or (code is None) == (provider_error is None)
    )
    if len(issuer_values) > 1 or (
        issuer_values and not provider.callback_issuer_matches(issuer_values[0])
    ):
        malformed = True
    if malformed:
        return _finish_callback_redirect(cookie_name, "provider_error", login_request)
    if provider_error is not None:
        error_code = "cancelled" if provider_error == "access_denied" else "provider_error"
        return _finish_callback_redirect(cookie_name, error_code, login_request)

    assert code is not None
    try:
        identity = await provider.exchange_identity(
            code=code,
            verifier=login_request.verifier,
            nonce=login_request.nonce,
        )
    except ExternalProviderError:
        return _finish_callback_redirect(cookie_name, "provider_error", login_request)

    store = request.app[KEY_STORE]
    user = await store.get_user_by_external_identity(identity.issuer, identity.subject)
    if user is None:
        try:
            email = await provider.verified_email(identity)
        except ExternalProviderError:
            return _finish_callback_redirect(cookie_name, "provider_error", login_request)
        if email is None:
            return _finish_callback_redirect(cookie_name, "email_required", login_request)
        password = new_external_account_password()
        salt, digest = await asyncio.to_thread(hash_password, password)
        result = await store.find_or_create_external_user(
            issuer=identity.issuer,
            subject=identity.subject,
            email=email,
            user_id=new_uuid(),
            password_salt=salt,
            password_hash=digest,
            created_at=now_ts(),
        )
        if result.status == "account_exists":
            return _finish_callback_redirect(cookie_name, "account_exists", login_request)
        user_id = result.user_id
    else:
        user_id = user["id"]
    if user_id is None:
        return _finish_callback_redirect(cookie_name, "provider_error", login_request)

    if login_request.app_state is not None:
        assert login_request.app_code_challenge is not None
        code = new_app_login_code()
        now = now_epoch()
        await store.create_app_login_code(
            code_hash=sha256_digest(code),
            user_id=user_id,
            code_challenge=login_request.app_code_challenge,
            now=format_epoch(now),
            expires_at=format_epoch(now + _APP_LOGIN_CODE_SECONDS),
        )
        return _app_callback_redirect(
            cookie_name,
            {"state": login_request.app_state, "code": code},
        )

    response = web.Response(status=303, headers={"Location": login_request.next_path})
    _clear_login_cookie(response, cookie_name)
    await issue_web_session(request, user_id, response)
    response.headers["Referrer-Policy"] = "no-referrer"
    return _no_store(response)


def register_external_auth_routes(app: web.Application) -> None:
    """Register the provider list, start and callback routes."""
    router = app.router
    router.add_get(f"{EXTERNAL_AUTH_PREFIX}/providers", handle_providers)
    router.add_post(f"{EXTERNAL_AUTH_PREFIX}/{{provider}}/start", handle_start)
    router.add_get(f"{EXTERNAL_AUTH_PREFIX}/{{provider}}/callback", handle_callback)


def _request_provider(request: web.Request) -> ExternalProvider | None:
    return configured_provider(request.app[KEY_CONFIG], request.match_info["provider"])


async def _start_body(request: web.Request) -> _StartRequest | None:
    if request.content_type != "application/json":
        return None
    try:
        body = await request.json(
            loads=lambda value: json.loads(
                value,
                parse_constant=lambda constant: (_ for _ in ()).throw(
                    ValueError(f"non-finite JSON number: {constant}")
                ),
            )
        )
    except Exception:
        return None
    if not isinstance(body, dict):
        return None

    if set(body) == {"app"}:
        app = body["app"]
        if not isinstance(app, dict) or set(app) != {"state", "code_challenge"}:
            return None
        if not all(is_urlsafe_token_32(app.get(field)) for field in ("state", "code_challenge")):
            return None
        return _StartRequest(
            next_path="/services",
            app_state=app["state"],
            app_code_challenge=app["code_challenge"],
        )

    if any(key != "next" for key in body):
        return None
    if "next" in body and not isinstance(body["next"], str):
        return None
    return _StartRequest(next_path=_next_path(body.get("next")))


def _next_path(value: str | None) -> str:
    if value == "/services" or (
        isinstance(value, str) and _ACTIVATION_PATH_PATTERN.fullmatch(value) is not None
    ):
        return value
    return "/services"


def _single_nonempty_query(request: web.Request, name: str) -> str | None:
    values = request.rel_url.query.getall(name, [])
    if len(values) != 1 or not values[0]:
        return None
    return values[0]


def _login_cookie_name(state: str) -> str:
    return f"__Host-conductor_login_{state}"


def _clear_login_cookie(response: web.Response, cookie_name: str) -> None:
    response.set_cookie(
        cookie_name,
        "",
        path="/",
        secure=True,
        httponly=True,
        samesite="Lax",
        max_age=0,
    )


def _login_redirect(error_code: str, next_path: str | None = None) -> web.Response:
    query = {"error": error_code}
    if next_path is not None:
        query["next"] = next_path
    response = web.Response(
        status=303,
        headers={"Location": f"/login?{urlencode(query)}", "Referrer-Policy": "no-referrer"},
    )
    return _no_store(response)


def _finish_callback_redirect(cookie_name: str, error_code: str, login_request) -> web.Response:
    if login_request.app_state is not None:
        return _app_callback_redirect(
            cookie_name,
            {"state": login_request.app_state, "error": error_code},
        )
    response = _login_redirect(error_code, login_request.next_path)
    _clear_login_cookie(response, cookie_name)
    return response


def _app_callback_redirect(cookie_name: str, query: dict[str, str]) -> web.Response:
    response = web.Response(
        status=303,
        headers={
            "Location": f"{_APP_CALLBACK_URL}?{urlencode(query)}",
            "Referrer-Policy": "no-referrer",
        },
    )
    _clear_login_cookie(response, cookie_name)
    return _no_store(response)


def _no_store(response: web.Response) -> web.Response:
    response.headers["Cache-Control"] = "no-store"
    return response
