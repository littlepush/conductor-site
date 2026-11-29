"""Protocol tests for the Google, GitHub and private OIDC adapters."""

from __future__ import annotations

import time
from urllib.parse import parse_qs, urlsplit

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer
from joserfc import jwk, jwt

from conductor_service.external_providers import (
    ExternalProviderError,
    GitHubProvider,
    OIDCProvider,
    _request_json,
    _validate_id_token_claims,
    pkce_challenge,
)

ISSUER = "https://id.example.org/realms/team"
CALLBACK = "https://conductor.example/api/conductor/auth/oidc/callback"


def _provider() -> OIDCProvider:
    return OIDCProvider(
        provider_id="oidc",
        display_name="Team SSO",
        issuer=ISSUER,
        client_id="client-id",
        client_secret="client-secret",
        callback_uri=CALLBACK,
        discovery_url=f"{ISSUER}/.well-known/openid-configuration",
    )


def _metadata(**overrides) -> dict:
    metadata = {
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/authorize",
        "token_endpoint": f"{ISSUER}/token",
        "jwks_uri": f"{ISSUER}/keys",
        "userinfo_endpoint": f"{ISSUER}/userinfo",
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
    }
    metadata.update(overrides)
    return metadata


def test_pkce_challenge_uses_sha256_base64url_without_padding() -> None:
    """PKCE uses the RFC 7636 S256 example value."""
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    assert pkce_challenge(verifier) == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


@pytest.mark.asyncio
async def test_provider_request_does_not_follow_redirects() -> None:
    """Provider requests reject redirects before sending data to another address."""
    target_requests = 0

    async def redirect(request: web.Request) -> web.Response:
        raise web.HTTPTemporaryRedirect(location="/target")

    async def target(request: web.Request) -> web.Response:
        nonlocal target_requests
        target_requests += 1
        return web.json_response({"unexpected": True})

    app = web.Application()
    app.router.add_post("/redirect", redirect)
    app.router.add_post("/target", target)
    async with TestServer(app) as server:
        with pytest.raises(ExternalProviderError, match="returned an error"):
            await _request_json(
                "POST",
                str(server.make_url("/redirect")),
                data={"client_secret": "must-not-be-forwarded"},
            )
    assert target_requests == 0


@pytest.mark.asyncio
async def test_oidc_authorization_url_uses_discovery_pkce_and_nonce(monkeypatch) -> None:
    """The authorization URL contains only the configured callback and generated values."""

    async def request_json(method, url, **kwargs):
        assert method == "GET"
        assert url == f"{ISSUER}/.well-known/openid-configuration"
        return _metadata()

    monkeypatch.setattr("conductor_service.external_providers._request_json", request_json)
    url = await _provider().authorization_url(
        state="state-value", challenge="challenge-value", nonce="nonce-value"
    )
    assert urlsplit(url).path == "/realms/team/authorize"
    assert parse_qs(urlsplit(url).query) == {
        "client_id": ["client-id"],
        "redirect_uri": [CALLBACK],
        "response_type": ["code"],
        "scope": ["openid email"],
        "state": ["state-value"],
        "code_challenge": ["challenge-value"],
        "code_challenge_method": ["S256"],
        "nonce": ["nonce-value"],
    }


@pytest.mark.asyncio
async def test_oidc_exchange_verifies_id_token_and_uses_verified_email(monkeypatch) -> None:
    """A signed RS256 token with matching claims returns its stable subject and email."""
    key = jwk.RSAKey.generate_key(auto_kid=True)
    now = int(time.time())
    encoded = jwt.encode(
        {"alg": "RS256", "kid": key.kid},
        {
            "iss": ISSUER,
            "sub": "subject-1",
            "aud": "client-id",
            "exp": now + 300,
            "iat": now,
            "nonce": "nonce-value",
            "email": "User@Example.com",
            "email_verified": True,
        },
        key,
        algorithms=["RS256"],
    )
    calls = []

    async def request_json(method, url, **kwargs):
        calls.append((method, url, kwargs))
        if url.endswith("openid-configuration"):
            return _metadata()
        if url.endswith("/token"):
            return {"id_token": encoded, "access_token": "access-token"}
        if url.endswith("/keys"):
            return {"keys": [key.as_dict(private=False)]}
        raise AssertionError(url)

    monkeypatch.setattr("conductor_service.external_providers._request_json", request_json)
    identity = await _provider().exchange_identity(
        code="authorization-code", verifier="v" * 43, nonce="nonce-value"
    )
    assert identity.issuer == ISSUER
    assert identity.subject == "subject-1"
    assert identity.email == "user@example.com"
    token_call = next(call for call in calls if call[1].endswith("/token"))
    assert token_call[2]["data"] == {
        "grant_type": "authorization_code",
        "code": "authorization-code",
        "redirect_uri": CALLBACK,
        "code_verifier": "v" * 43,
    }
    assert token_call[2]["headers"]["Authorization"].startswith("Basic ")


@pytest.mark.asyncio
async def test_oidc_exchange_rejects_pkce_mismatch(monkeypatch) -> None:
    """A token endpoint PKCE rejection stops before any identity is accepted."""
    key_requests = 0

    async def request_json(method, url, **kwargs):
        nonlocal key_requests
        if url.endswith("openid-configuration"):
            return _metadata()
        if url.endswith("/token"):
            assert kwargs["data"]["code_verifier"] == "wrong-verifier"
            raise ExternalProviderError("PKCE verifier does not match")
        if url.endswith("/keys"):
            key_requests += 1
        raise AssertionError(url)

    monkeypatch.setattr("conductor_service.external_providers._request_json", request_json)
    with pytest.raises(ExternalProviderError, match="PKCE"):
        await _provider().exchange_identity(
            code="authorization-code", verifier="wrong-verifier", nonce="nonce-value"
        )
    assert key_requests == 0


@pytest.mark.asyncio
async def test_oidc_retries_unknown_key_once_and_rejects_bad_signature(monkeypatch) -> None:
    """An unknown token key causes one JWKS refresh and then fails verification."""
    signing_key = jwk.RSAKey.generate_key(auto_kid=True)
    published_key = jwk.RSAKey.generate_key(auto_kid=True)
    now = int(time.time())
    encoded = jwt.encode(
        {"alg": "RS256", "kid": signing_key.kid},
        {
            "iss": ISSUER,
            "sub": "subject-1",
            "aud": "client-id",
            "exp": now + 300,
            "iat": now,
            "nonce": "nonce-value",
        },
        signing_key,
        algorithms=["RS256"],
    )
    key_fetches = 0

    async def request_json(method, url, **kwargs):
        nonlocal key_fetches
        if url.endswith("openid-configuration"):
            return _metadata()
        if url.endswith("/token"):
            return {"id_token": encoded}
        if url.endswith("/keys"):
            key_fetches += 1
            return {"keys": [published_key.as_dict(private=False)]}
        raise AssertionError(url)

    monkeypatch.setattr("conductor_service.external_providers._request_json", request_json)
    with pytest.raises(ExternalProviderError, match="signature"):
        await _provider().exchange_identity(
            code="authorization-code", verifier="v" * 43, nonce="nonce-value"
        )
    assert key_fetches == 2


@pytest.mark.asyncio
async def test_oidc_uses_userinfo_only_for_matching_subject(monkeypatch) -> None:
    """An unverified ID token email can be replaced only by matching user information."""
    key = jwk.RSAKey.generate_key(auto_kid=True)
    now = int(time.time())
    encoded = jwt.encode(
        {"alg": "RS256", "kid": key.kid},
        {
            "iss": ISSUER,
            "sub": "subject-1",
            "aud": "client-id",
            "exp": now + 300,
            "iat": now,
            "nonce": "nonce-value",
            "email": "ignored@example.com",
            "email_verified": False,
        },
        key,
        algorithms=["RS256"],
    )

    async def request_json(method, url, **kwargs):
        if url.endswith("openid-configuration"):
            return _metadata()
        if url.endswith("/token"):
            return {"id_token": encoded, "access_token": "access-token"}
        if url.endswith("/keys"):
            return {"keys": [key.as_dict(private=False)]}
        if url.endswith("/userinfo"):
            return {
                "sub": "different-subject",
                "email": "verified@example.com",
                "email_verified": True,
            }
        raise AssertionError(url)

    monkeypatch.setattr("conductor_service.external_providers._request_json", request_json)
    provider = _provider()
    identity = await provider.exchange_identity(
        code="authorization-code", verifier="v" * 43, nonce="nonce-value"
    )
    with pytest.raises(ExternalProviderError, match="subject"):
        await provider.verified_email(identity)


@pytest.mark.asyncio
async def test_github_uses_numeric_id_and_paginates_private_emails(monkeypatch) -> None:
    """GitHub identity uses the numeric id and selects a verified primary private email."""
    pages = []

    async def request_json(method, url, **kwargs):
        if url.endswith("/access_token"):
            return {"access_token": "github-token"}
        if url.endswith("/user"):
            return {"id": 12345, "login": "not-an-identity-key"}
        if url.endswith("/user/emails"):
            page = kwargs["params"]["page"]
            pages.append(page)
            if page == "1":
                return [
                    {"email": f"secondary-{index}@example.com", "primary": False, "verified": True}
                    for index in range(100)
                ]
            return [{"email": "Primary@Example.com", "primary": True, "verified": True}]
        raise AssertionError(url)

    monkeypatch.setattr("conductor_service.external_providers._request_json", request_json)
    provider = GitHubProvider(
        client_id="github-client",
        client_secret="github-secret",
        callback_uri="https://conductor.example/api/conductor/auth/github/callback",
    )
    identity = await provider.exchange_identity(code="code", verifier="v" * 43, nonce=None)
    email = await provider.verified_email(identity)
    assert identity.issuer == "https://github.com"
    assert identity.subject == "12345"
    assert identity.email is None
    assert email == "primary@example.com"
    assert pages == ["1", "2"]


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"iss": "https://wrong.example"}, "issuer"),
        ({"aud": "other-client"}, "audience"),
        ({"aud": ["client-id", "other-client"]}, "azp"),
        ({"nonce": "wrong-nonce"}, "nonce"),
        ({"exp": 1}, "expired"),
        ({"iat": 9999999999}, "future"),
        ({"nbf": 9999999999}, "active"),
    ],
)
def test_oidc_claim_validation_rejects_mismatches(change: dict, message: str) -> None:
    """Issuer, audience, time and nonce checks all reject invalid signed claims."""
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "sub": "subject-1",
        "aud": "client-id",
        "exp": now + 300,
        "iat": now,
        "nonce": "nonce-value",
    }
    claims.update(change)
    with pytest.raises(ExternalProviderError, match=message):
        _validate_id_token_claims(
            claims,
            client_id="client-id",
            nonce="nonce-value",
            issuer_matches=lambda issuer: issuer == ISSUER,
        )


@pytest.mark.parametrize("claim", ["exp", "iat", "nbf"])
@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_oidc_claim_validation_rejects_non_finite_times(claim: str, value: float) -> None:
    """Every OIDC time claim must be a finite JSON number."""
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "sub": "subject-1",
        "aud": "client-id",
        "exp": now + 300,
        "iat": now,
        "nonce": "nonce-value",
    }
    claims[claim] = value
    with pytest.raises(ExternalProviderError, match=f"{claim} claim is invalid"):
        _validate_id_token_claims(
            claims,
            client_id="client-id",
            nonce="nonce-value",
            issuer_matches=lambda issuer: issuer == ISSUER,
        )
