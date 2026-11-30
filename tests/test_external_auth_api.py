"""HTTP tests for external provider discovery, start and callback routes."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
import pytest_asyncio
from aiohttp.test_utils import TestClient, TestServer

from conductor_service.config import Config, OAuthClientConfig, OIDCClientConfig
from conductor_service.external_providers import (
    GOOGLE_ISSUER,
    ExternalIdentity,
    ExternalProviderError,
    GitHubProvider,
    OIDCProvider,
    pkce_challenge,
)
from conductor_service.keys import KEY_DB
from conductor_service.security import is_urlsafe_token_32
from conductor_service.server import create_app
from helpers import PUBLIC_URL, bearer_headers, cookie_headers, register_user, session_cookie

APP_STATE = "A" * 43
APP_CODE_VERIFIER = "g" * 43
APP_CODE_CHALLENGE = pkce_challenge(APP_CODE_VERIFIER)


@pytest_asyncio.fixture
async def external_client(database_url: str) -> AsyncIterator[TestClient]:
    """A real app with all three provider configurations enabled."""
    config = Config(
        host="127.0.0.1",
        port=0,
        database_url=database_url,
        public_url=PUBLIC_URL,
        google=OAuthClientConfig("google-client", "google-secret"),
        github=OAuthClientConfig("github-client", "github-secret"),
        oidc=OIDCClientConfig(
            "https://id.example.org/realms/team", "oidc-client", "oidc-secret", "Team SSO"
        ),
    )
    async with TestClient(TestServer(create_app(config))) as test_client:
        yield test_client


async def _start_github(client: TestClient, next_path: str = "/services"):
    response = await client.post(
        "/api/conductor/auth/github/start",
        json={"next": next_path},
        headers={"Origin": PUBLIC_URL},
    )
    assert response.status == 200
    body = await response.json()
    state = parse_qs(urlsplit(body["authorization_url"]).query)["state"][0]
    cookie_name = f"__Host-conductor_login_{state}"
    return response, state, cookie_name, response.cookies[cookie_name].value


async def _start_google(client: TestClient):
    response = await client.post(
        "/api/conductor/auth/google/start",
        json={"next": "/services"},
        headers={"Origin": PUBLIC_URL},
    )
    assert response.status == 200
    body = await response.json()
    state = parse_qs(urlsplit(body["authorization_url"]).query)["state"][0]
    cookie_name = f"__Host-conductor_login_{state}"
    return state, cookie_name, response.cookies[cookie_name].value


async def _start_app(client: TestClient, provider_id: str = "github"):
    response = await client.post(
        f"/api/conductor/auth/{provider_id}/start",
        json={"app": {"state": APP_STATE, "code_challenge": APP_CODE_CHALLENGE}},
        headers={"Origin": PUBLIC_URL},
    )
    assert response.status == 200
    body = await response.json()
    state = parse_qs(urlsplit(body["authorization_url"]).query)["state"][0]
    cookie_name = f"__Host-conductor_login_{state}"
    return response, state, cookie_name, response.cookies[cookie_name].value


@pytest.mark.asyncio
async def test_provider_list_is_ordered_and_hides_credentials(external_client: TestClient) -> None:
    """The public list contains enabled ids and names in the specified order."""
    response = await external_client.get("/api/conductor/auth/providers")
    assert response.status == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert await response.json() == {
        "providers": [
            {"id": "google", "display_name": "Google"},
            {"id": "github", "display_name": "GitHub"},
            {"id": "oidc", "display_name": "Team SSO"},
        ]
    }


@pytest.mark.asyncio
async def test_provider_list_is_empty_and_disabled_routes_are_not_found(client: TestClient) -> None:
    """Default configuration exposes no external providers or start routes."""
    listed = await client.get("/api/conductor/auth/providers")
    assert await listed.json() == {"providers": []}
    start = await client.post(
        "/api/conductor/auth/google/start", json={}, headers={"Origin": PUBLIC_URL}
    )
    assert start.status == 404
    callback = await client.get("/api/conductor/auth/google/callback?state=x&code=x")
    assert callback.status == 404


@pytest.mark.asyncio
async def test_start_returns_pkce_url_and_bound_cookie(external_client: TestClient) -> None:
    """Start stores a valid device return path and sets the ten-minute host cookie."""
    next_path = "/activate?code=AB3DEFGH"
    response, state, cookie_name, _ = await _start_github(external_client, next_path)
    body = await response.json()
    query = parse_qs(urlsplit(body["authorization_url"]).query)
    assert query["client_id"] == ["github-client"]
    assert query["redirect_uri"] == [f"{PUBLIC_URL}/api/conductor/auth/github/callback"]
    assert query["scope"] == ["user:email"]
    assert query["code_challenge_method"] == ["S256"]
    assert query["state"] == [state]
    assert len(query["code_challenge"][0]) == 43
    raw_cookie = next(
        value
        for value in response.headers.getall("Set-Cookie")
        if value.startswith(f"{cookie_name}=")
    ).lower()
    assert "secure" in raw_cookie
    assert "httponly" in raw_cookie
    assert "samesite=lax" in raw_cookie
    assert "max-age=600" in raw_cookie
    assert "path=/" in raw_cookie
    assert response.headers["Cache-Control"] == "no-store"


@pytest.mark.asyncio
async def test_app_login_page_confirms_enabled_provider_without_starting(
    external_client: TestClient,
) -> None:
    """The confirmation GET validates App values, names the provider, and has no DB write."""
    response = await external_client.get(
        f"/app-login/oidc?state={APP_STATE}&code_challenge={APP_CODE_CHALLENGE}"
    )
    body = await response.text()

    assert response.status == 200
    assert "Continue to C Major with Team SSO" in body
    assert f'data-app-state="{APP_STATE}"' in body
    assert f'data-code-challenge="{APP_CODE_CHALLENGE}"' in body
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Content-Security-Policy"] == "frame-ancestors 'none'"
    assert (
        await external_client.app[KEY_DB].pool.fetchval(
            "SELECT COUNT(*) FROM external_login_requests"
        )
        == 0
    )


@pytest.mark.asyncio
async def test_app_login_page_rejects_disabled_provider_and_invalid_query(
    client: TestClient, external_client: TestClient
) -> None:
    """Disabled providers are 404 and missing, repeated, extra, or malformed values are 400."""
    disabled = await client.get(
        f"/app-login/google?state={APP_STATE}&code_challenge={APP_CODE_CHALLENGE}"
    )
    assert disabled.status == 404
    assert disabled.headers["Cache-Control"] == "no-store"

    paths = [
        f"/app-login/github?state={APP_STATE}",
        f"/app-login/github?state={APP_STATE}&state={APP_STATE}"
        f"&code_challenge={APP_CODE_CHALLENGE}",
        f"/app-login/github?state={APP_STATE}&code_challenge={APP_CODE_CHALLENGE}&extra=x",
        f"/app-login/github?state={'B' * 43}&code_challenge={APP_CODE_CHALLENGE}",
    ]
    for path in paths:
        response = await external_client.get(path)
        assert response.status == 400
        assert response.headers["Cache-Control"] == "no-store"


@pytest.mark.asyncio
async def test_app_start_shape_is_supported_for_every_external_provider(
    external_client: TestClient, monkeypatch
) -> None:
    """Google, GitHub, and custom OIDC starts persist the App state and challenge."""

    async def authorization_url(self, *, state, challenge, nonce):
        return f"https://identity.example/authorize?{urlencode({'state': state})}"

    monkeypatch.setattr(OIDCProvider, "authorization_url", authorization_url)
    for provider_id in ("google", "github", "oidc"):
        await _start_app(external_client, provider_id)

    rows = await external_client.app[KEY_DB].pool.fetch(
        "SELECT provider, next_path, app_state, app_code_challenge"
        " FROM external_login_requests ORDER BY provider"
    )
    assert [row["provider"] for row in rows] == ["github", "google", "oidc"]
    assert all(row["next_path"] == "/services" for row in rows)
    assert all(row["app_state"] == APP_STATE for row in rows)
    assert all(row["app_code_challenge"] == APP_CODE_CHALLENGE for row in rows)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [
        {"app": {"state": APP_STATE}},
        {"app": {"state": APP_STATE, "code_challenge": APP_CODE_CHALLENGE, "extra": "x"}},
        {"app": {"state": "B" * 43, "code_challenge": APP_CODE_CHALLENGE}},
        {"next": "/services", "app": {"state": APP_STATE, "code_challenge": APP_CODE_CHALLENGE}},
    ],
)
async def test_app_start_rejects_invalid_shapes(external_client: TestClient, payload: dict) -> None:
    """App start accepts exactly one App object with two canonical 32-byte values."""
    response = await external_client.post(
        "/api/conductor/auth/github/start", json=payload, headers={"Origin": PUBLIC_URL}
    )
    assert response.status == 400
    assert response.headers["Cache-Control"] == "no-store"


@pytest.mark.asyncio
async def test_app_callback_issues_one_time_code_and_exchange_returns_account_token(
    external_client: TestClient, monkeypatch
) -> None:
    """A verified App request returns a code that can mint exactly one account token."""

    async def exchange_identity(self, *, code, verifier, nonce):
        return ExternalIdentity(
            issuer="https://github.com", subject="app-subject", email="app@example.com"
        )

    monkeypatch.setattr(GitHubProvider, "exchange_identity", exchange_identity)
    _, state, cookie_name, cookie_value = await _start_app(external_client)
    callback = await external_client.get(
        f"/api/conductor/auth/github/callback?state={state}&code=provider-code",
        headers={"Cookie": f"{cookie_name}={cookie_value}"},
        allow_redirects=False,
    )

    location = urlsplit(callback.headers["Location"])
    result = parse_qs(location.query)
    assert callback.status == 303
    assert location.scheme == "cc.impush.conductor.cmajor"
    assert location.netloc == ""
    assert location.path == "/signin"
    assert result["state"] == [APP_STATE]
    code = result["code"][0]
    assert is_urlsafe_token_32(code)
    assert session_cookie(callback) is None
    assert callback.headers["Referrer-Policy"] == "no-referrer"
    assert callback.headers["Cache-Control"] == "no-store"

    exchanged = await external_client.post(
        "/api/conductor/app-tokens/exchange",
        json={"code": code, "code_verifier": APP_CODE_VERIFIER},
    )
    assert exchanged.status == 201
    assert exchanged.headers["Cache-Control"] == "no-store"
    grant = await exchanged.json()
    assert grant["user"]["email"] == "app@example.com"
    assert (
        await external_client.get("/api/conductor/me", headers=bearer_headers(grant["token"]))
    ).status == 200

    replay = await external_client.post(
        "/api/conductor/app-tokens/exchange",
        json={"code": code, "code_verifier": APP_CODE_VERIFIER},
    )
    assert replay.status == 401


@pytest.mark.asyncio
async def test_app_callback_returns_fixed_errors_for_provider_failure_and_email_conflict(
    external_client: TestClient, monkeypatch
) -> None:
    """Provider rejection and a conflicting email return only App state and a fixed error."""

    _, state, cookie_name, cookie_value = await _start_app(external_client)
    cancelled = await external_client.get(
        f"/api/conductor/auth/github/callback?state={state}&error=access_denied",
        headers={"Cookie": f"{cookie_name}={cookie_value}"},
        allow_redirects=False,
    )
    assert parse_qs(urlsplit(cancelled.headers["Location"]).query) == {
        "state": [APP_STATE],
        "error": ["cancelled"],
    }

    async def provider_failure(self, *, code, verifier, nonce):
        raise ExternalProviderError("provider rejected the code")

    monkeypatch.setattr(GitHubProvider, "exchange_identity", provider_failure)
    _, state, cookie_name, cookie_value = await _start_app(external_client)
    failed = await external_client.get(
        f"/api/conductor/auth/github/callback?state={state}&code=provider-code",
        headers={"Cookie": f"{cookie_name}={cookie_value}"},
        allow_redirects=False,
    )
    assert parse_qs(urlsplit(failed.headers["Location"]).query) == {
        "state": [APP_STATE],
        "error": ["provider_error"],
    }

    await register_user(external_client, email="existing@example.com")

    async def conflicting_identity(self, *, code, verifier, nonce):
        return ExternalIdentity(
            issuer="https://github.com", subject="new-subject", email="existing@example.com"
        )

    monkeypatch.setattr(GitHubProvider, "exchange_identity", conflicting_identity)
    _, state, cookie_name, cookie_value = await _start_app(external_client)
    conflict = await external_client.get(
        f"/api/conductor/auth/github/callback?state={state}&code=provider-code",
        headers={"Cookie": f"{cookie_name}={cookie_value}"},
        allow_redirects=False,
    )
    assert parse_qs(urlsplit(conflict.headers["Location"]).query) == {
        "state": [APP_STATE],
        "error": ["account_exists"],
    }


@pytest.mark.asyncio
async def test_unbound_app_callback_uses_site_expiry_and_preserves_valid_request(
    external_client: TestClient, monkeypatch
) -> None:
    """A wrong browser binding gets the Site expiry page and cannot consume the request."""

    async def exchange_identity(self, *, code, verifier, nonce):
        return ExternalIdentity(
            issuer="https://github.com", subject="bound-app", email="bound-app@example.com"
        )

    monkeypatch.setattr(GitHubProvider, "exchange_identity", exchange_identity)
    _, state, cookie_name, cookie_value = await _start_app(external_client)
    path = f"/api/conductor/auth/github/callback?state={state}&code=provider-code"
    wrong = await external_client.get(
        path,
        headers={"Cookie": f"{cookie_name}=wrong-binding"},
        allow_redirects=False,
    )
    assert wrong.headers["Location"] == "/login?error=expired"

    correct = await external_client.get(
        path,
        headers={"Cookie": f"{cookie_name}={cookie_value}"},
        allow_redirects=False,
    )
    assert urlsplit(correct.headers["Location"]).scheme == "cc.impush.conductor.cmajor"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("headers", "payload", "expected_status"),
    [
        ({}, {}, 403),
        ({"Origin": "https://other.example"}, {}, 403),
        ({"Origin": PUBLIC_URL}, {"next": 3}, 400),
        ({"Origin": PUBLIC_URL}, {"extra": True}, 400),
    ],
)
async def test_start_rejects_invalid_origin_and_body(
    external_client: TestClient, headers: dict[str, str], payload: dict, expected_status: int
) -> None:
    """Start accepts only a same-origin JSON object with the optional string field."""
    response = await external_client.post(
        "/api/conductor/auth/github/start", json=payload, headers=headers
    )
    assert response.status == expected_status
    assert response.headers["Cache-Control"] == "no-store"


@pytest.mark.asyncio
async def test_callback_creates_account_session_and_rejects_replay(
    external_client: TestClient, monkeypatch
) -> None:
    """A verified identity creates one account, redirects, and cannot reuse its state."""

    async def exchange_identity(self, *, code, verifier, nonce):
        assert code == "provider-code"
        assert len(verifier) == 43
        assert nonce is None
        return ExternalIdentity(
            issuer="https://github.com", subject="12345", email="new@example.com"
        )

    monkeypatch.setattr(GitHubProvider, "exchange_identity", exchange_identity)
    _, state, cookie_name, cookie_value = await _start_github(external_client)
    callback_path = f"/api/conductor/auth/github/callback?state={state}&code=provider-code"
    response = await external_client.get(
        callback_path,
        headers={"Cookie": f"{cookie_name}={cookie_value}"},
        allow_redirects=False,
    )
    assert response.status == 303
    assert response.headers["Location"] == "/services"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["Cache-Control"] == "no-store"
    cookie = session_cookie(response)
    assert cookie is not None
    me = await external_client.get("/api/conductor/me", headers=cookie_headers(cookie))
    assert (await me.json())["user"]["email"] == "new@example.com"

    replay = await external_client.get(
        callback_path,
        headers={"Cookie": f"{cookie_name}={cookie_value}"},
        allow_redirects=False,
    )
    assert replay.status == 303
    assert replay.headers["Location"] == "/login?error=expired"
    assert session_cookie(replay) is None


@pytest.mark.asyncio
async def test_google_callback_creates_account_session(
    external_client: TestClient, monkeypatch
) -> None:
    """Google state, nonce and compatible issuer complete a successful callback."""

    async def authorization_url(self, *, state, challenge, nonce):
        assert self.provider_id == "google"
        assert len(challenge) == 43
        assert nonce is not None and len(nonce) == 43
        return f"https://accounts.google.com/o/oauth2/v2/auth?{urlencode({'state': state})}"

    async def exchange_identity(self, *, code, verifier, nonce):
        assert self.provider_id == "google"
        assert code == "google-code"
        assert len(verifier) == 43
        assert nonce is not None and len(nonce) == 43
        return ExternalIdentity(
            issuer=GOOGLE_ISSUER,
            subject="google-subject",
            email="google-user@example.com",
        )

    monkeypatch.setattr(OIDCProvider, "authorization_url", authorization_url)
    monkeypatch.setattr(OIDCProvider, "exchange_identity", exchange_identity)
    state, cookie_name, cookie_value = await _start_google(external_client)
    response = await external_client.get(
        f"/api/conductor/auth/google/callback?state={state}&code=google-code"
        "&iss=accounts.google.com",
        headers={"Cookie": f"{cookie_name}={cookie_value}"},
        allow_redirects=False,
    )
    assert response.status == 303
    assert response.headers["Location"] == "/services"
    cookie = session_cookie(response)
    assert cookie is not None
    me = await external_client.get("/api/conductor/me", headers=cookie_headers(cookie))
    assert (await me.json())["user"]["email"] == "google-user@example.com"


@pytest.mark.asyncio
async def test_google_pkce_failure_does_not_issue_session(
    external_client: TestClient, monkeypatch
) -> None:
    """A provider PKCE rejection returns to login without issuing a session."""

    async def authorization_url(self, *, state, challenge, nonce):
        return f"https://accounts.google.com/o/oauth2/v2/auth?{urlencode({'state': state})}"

    async def exchange_identity(self, *, code, verifier, nonce):
        raise ExternalProviderError("PKCE verifier does not match")

    monkeypatch.setattr(OIDCProvider, "authorization_url", authorization_url)
    monkeypatch.setattr(OIDCProvider, "exchange_identity", exchange_identity)
    state, cookie_name, cookie_value = await _start_google(external_client)
    response = await external_client.get(
        f"/api/conductor/auth/google/callback?state={state}&code=google-code",
        headers={"Cookie": f"{cookie_name}={cookie_value}"},
        allow_redirects=False,
    )
    assert parse_qs(urlsplit(response.headers["Location"]).query) == {
        "error": ["provider_error"],
        "next": ["/services"],
    }
    assert session_cookie(response) is None


@pytest.mark.asyncio
async def test_wrong_browser_cannot_consume_another_browser_request(
    external_client: TestClient, monkeypatch
) -> None:
    """A binding mismatch fails without preventing the original browser callback."""

    async def exchange_identity(self, *, code, verifier, nonce):
        return ExternalIdentity(
            issuer="https://github.com", subject="12346", email="bound@example.com"
        )

    monkeypatch.setattr(GitHubProvider, "exchange_identity", exchange_identity)
    _, state, cookie_name, cookie_value = await _start_github(external_client)
    path = f"/api/conductor/auth/github/callback?state={state}&code=provider-code"
    wrong = await external_client.get(
        path,
        headers={"Cookie": f"{cookie_name}=wrong-binding"},
        allow_redirects=False,
    )
    assert wrong.headers["Location"] == "/login?error=expired"

    correct = await external_client.get(
        path,
        headers={"Cookie": f"{cookie_name}={cookie_value}"},
        allow_redirects=False,
    )
    assert correct.headers["Location"] == "/services"
    assert session_cookie(correct) is not None


@pytest.mark.asyncio
async def test_cancelled_callback_preserves_saved_device_return(
    external_client: TestClient,
) -> None:
    """A recognized access denial returns to login with the saved activation target."""
    next_path = "/activate?code=AB3DEFGH"
    _, state, cookie_name, cookie_value = await _start_github(external_client, next_path)
    response = await external_client.get(
        f"/api/conductor/auth/github/callback?state={state}&error=access_denied",
        headers={"Cookie": f"{cookie_name}={cookie_value}"},
        allow_redirects=False,
    )
    assert response.status == 303
    location = urlsplit(response.headers["Location"])
    assert location.path == "/login"
    assert parse_qs(location.query) == {"error": ["cancelled"], "next": [next_path]}
    assert session_cookie(response) is None


@pytest.mark.asyncio
async def test_callback_requires_verified_email_for_first_account(
    external_client: TestClient, monkeypatch
) -> None:
    """A first external identity without a verified email receives email_required."""

    async def exchange_identity(self, *, code, verifier, nonce):
        return ExternalIdentity(issuer="https://github.com", subject="12347", email=None)

    monkeypatch.setattr(GitHubProvider, "exchange_identity", exchange_identity)
    _, state, cookie_name, cookie_value = await _start_github(external_client)
    response = await external_client.get(
        f"/api/conductor/auth/github/callback?state={state}&code=provider-code",
        headers={"Cookie": f"{cookie_name}={cookie_value}"},
        allow_redirects=False,
    )
    query = parse_qs(urlsplit(response.headers["Location"]).query)
    assert query == {"error": ["email_required"], "next": ["/services"]}
    assert session_cookie(response) is None


@pytest.mark.asyncio
async def test_callback_rejects_duplicate_security_parameters(
    external_client: TestClient, monkeypatch
) -> None:
    """A repeated authorization code consumes the request without calling the provider."""
    called = False

    async def exchange_identity(self, *, code, verifier, nonce):
        nonlocal called
        called = True
        raise AssertionError("provider exchange must not run")

    monkeypatch.setattr(GitHubProvider, "exchange_identity", exchange_identity)
    _, state, cookie_name, cookie_value = await _start_github(external_client)
    response = await external_client.get(
        f"/api/conductor/auth/github/callback?state={state}&code=one&code=two",
        headers={"Cookie": f"{cookie_name}={cookie_value}"},
        allow_redirects=False,
    )
    assert called is False
    assert parse_qs(urlsplit(response.headers["Location"]).query) == {
        "error": ["provider_error"],
        "next": ["/services"],
    }


@pytest.mark.asyncio
async def test_existing_identity_does_not_request_email_again(
    external_client: TestClient, monkeypatch
) -> None:
    """A linked identity signs in with its local email without another provider email request."""
    exchanges = 0

    async def exchange_identity(self, *, code, verifier, nonce):
        nonlocal exchanges
        exchanges += 1
        return ExternalIdentity(
            issuer="https://github.com",
            subject="existing-subject",
            email="first@example.com" if exchanges == 1 else None,
        )

    async def verified_email(self, identity):
        if identity.email is None:
            raise AssertionError("existing identity must not request an email")
        return identity.email

    monkeypatch.setattr(GitHubProvider, "exchange_identity", exchange_identity)
    monkeypatch.setattr(GitHubProvider, "verified_email", verified_email)
    for _ in range(2):
        _, state, cookie_name, cookie_value = await _start_github(external_client)
        response = await external_client.get(
            f"/api/conductor/auth/github/callback?state={state}&code=provider-code",
            headers={"Cookie": f"{cookie_name}={cookie_value}"},
            allow_redirects=False,
        )
        assert response.headers["Location"] == "/services"
        assert session_cookie(response) is not None


@pytest.mark.asyncio
async def test_parallel_browser_tabs_complete_independent_logins(
    external_client: TestClient, monkeypatch
) -> None:
    """Two started tabs can complete their bound requests independently."""

    async def exchange_identity(self, *, code, verifier, nonce):
        await asyncio.sleep(0)
        return ExternalIdentity(
            issuer="https://github.com",
            subject=f"subject-{code}",
            email=f"{code}@example.com",
        )

    monkeypatch.setattr(GitHubProvider, "exchange_identity", exchange_identity)
    starts = [await _start_github(external_client) for _ in range(2)]

    async def finish(index: int):
        _, state, cookie_name, cookie_value = starts[index]
        return await external_client.get(
            f"/api/conductor/auth/github/callback?state={state}&code=tab-{index}",
            headers={"Cookie": f"{cookie_name}={cookie_value}"},
            allow_redirects=False,
        )

    responses = await asyncio.gather(finish(1), finish(0))
    assert [response.status for response in responses] == [303, 303]
    assert [response.headers["Location"] for response in responses] == [
        "/services",
        "/services",
    ]
    cookies = [session_cookie(response) for response in responses]
    assert all(cookie is not None for cookie in cookies)
    assert len(set(cookies)) == 2
