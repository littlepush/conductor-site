"""Google, GitHub and private OIDC authorization protocol adapters.

The API layer supplies trusted configuration, short-lived state, PKCE and
nonce values. This module performs provider discovery, token exchange and
identity verification. It returns only the stable issuer, subject and an
optional verified email; provider credentials and tokens never leave it.
"""

from __future__ import annotations

import base64
import hashlib
import math
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

import aiohttp
from joserfc import jwk, jwt
from joserfc.errors import InvalidKeyIdError, JoseError

from conductor_service.config import Config
from conductor_service.validation import is_valid_email

GOOGLE_ISSUER = "https://accounts.google.com"
GITHUB_ISSUER = "https://github.com"

_GOOGLE_DISCOVERY_URL = f"{GOOGLE_ISSUER}/.well-known/openid-configuration"
_GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
_GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
_GITHUB_USER_URL = "https://api.github.com/user"
_GITHUB_EMAILS_URL = "https://api.github.com/user/emails"
_REQUEST_TIMEOUT_SECONDS = 15
_CLOCK_SKEW_SECONDS = 60


class ExternalProviderError(Exception):
    """An external response was unavailable, invalid or denied verification."""


@dataclass(frozen=True)
class ExternalIdentity:
    """The verified identity fields accepted by the local account layer."""

    issuer: str
    subject: str
    email: str | None


@dataclass(frozen=True)
class OIDCMetadata:
    """Trusted fields selected from one OIDC discovery response."""

    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    userinfo_endpoint: str | None
    token_auth_methods: tuple[str, ...]


class ExternalProvider:
    """Common operations used by the external sign-in routes."""

    provider_id: str
    display_name: str
    issuer: str
    client_id: str
    callback_uri: str

    async def authorization_url(self, *, state: str, challenge: str, nonce: str | None) -> str:
        """Build an authorization URL from trusted provider information."""
        raise NotImplementedError

    async def exchange_identity(
        self, *, code: str, verifier: str, nonce: str | None
    ) -> ExternalIdentity:
        """Exchange one authorization code and verify the returned identity."""
        raise NotImplementedError

    async def verified_email(self, identity: ExternalIdentity) -> str | None:
        """Return a verified email when a new local account needs one."""
        return identity.email

    def callback_issuer_matches(self, issuer: str) -> bool:
        """Whether an optional authorization-response issuer is expected."""
        return issuer == self.issuer


class OIDCProvider(ExternalProvider):
    """Authorization code, PKCE and signed ID token support for OIDC."""

    def __init__(
        self,
        *,
        provider_id: str,
        display_name: str,
        issuer: str,
        client_id: str,
        client_secret: str,
        callback_uri: str,
        discovery_url: str,
        google_issuer_compatibility: bool = False,
    ) -> None:
        self.provider_id = provider_id
        self.display_name = display_name
        self.issuer = issuer
        self.client_id = client_id
        self.callback_uri = callback_uri
        self._client_secret = client_secret
        self._discovery_url = discovery_url
        self._google_issuer_compatibility = google_issuer_compatibility
        self._access_token: str | None = None
        self._userinfo_endpoint: str | None = None

    def callback_issuer_matches(self, issuer: str) -> bool:
        """Google permits its documented issuer without the HTTPS prefix."""
        if self._google_issuer_compatibility:
            return issuer in (GOOGLE_ISSUER, "accounts.google.com")
        return issuer == self.issuer

    async def authorization_url(self, *, state: str, challenge: str, nonce: str | None) -> str:
        if nonce is None:
            raise ExternalProviderError("OIDC authorization requires a nonce")
        metadata = await self._metadata()
        query = urlencode(
            {
                "client_id": self.client_id,
                "redirect_uri": self.callback_uri,
                "response_type": "code",
                "scope": "openid email",
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "nonce": nonce,
            }
        )
        return _append_query(metadata.authorization_endpoint, query)

    async def exchange_identity(
        self, *, code: str, verifier: str, nonce: str | None
    ) -> ExternalIdentity:
        if nonce is None:
            raise ExternalProviderError("OIDC callback is missing its nonce")
        metadata = await self._metadata()
        token_data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.callback_uri,
            "code_verifier": verifier,
        }
        headers: dict[str, str] = {"Accept": "application/json"}
        if "client_secret_basic" in metadata.token_auth_methods:
            credentials = f"{quote(self.client_id, safe='')}:{quote(self._client_secret, safe='')}"
            encoded = base64.b64encode(credentials.encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {encoded}"
        elif "client_secret_post" in metadata.token_auth_methods:
            token_data["client_id"] = self.client_id
            token_data["client_secret"] = self._client_secret
        else:
            raise ExternalProviderError(
                "OIDC token endpoint has no supported client authentication"
            )
        token_response = await _request_json(
            "POST", metadata.token_endpoint, data=token_data, headers=headers
        )
        if not isinstance(token_response, dict):
            raise ExternalProviderError("OIDC token response is not an object")
        id_token = token_response.get("id_token")
        if not isinstance(id_token, str) or not id_token:
            raise ExternalProviderError("OIDC token response has no ID token")
        claims = await self._verified_claims(id_token, metadata.jwks_uri, nonce)
        subject = claims["sub"]
        email = _verified_email(claims)
        access_token = token_response.get("access_token")
        self._access_token = (
            access_token if isinstance(access_token, str) and access_token else None
        )
        self._userinfo_endpoint = metadata.userinfo_endpoint
        return ExternalIdentity(issuer=self.issuer, subject=subject, email=email)

    async def verified_email(self, identity: ExternalIdentity) -> str | None:
        """Use userinfo only when the signed token did not provide a verified email."""
        if identity.email is not None:
            return identity.email
        if self._userinfo_endpoint is None or self._access_token is None:
            return None
        userinfo = await _request_json(
            "GET",
            self._userinfo_endpoint,
            headers={
                "Authorization": f"Bearer {self._access_token}",
                "Accept": "application/json",
            },
        )
        if not isinstance(userinfo, dict) or userinfo.get("sub") != identity.subject:
            raise ExternalProviderError("OIDC user information subject does not match")
        return _verified_email(userinfo)

    async def _metadata(self) -> OIDCMetadata:
        payload = await _request_json(
            "GET", self._discovery_url, headers={"Accept": "application/json"}
        )
        if not isinstance(payload, dict) or not self.callback_issuer_matches(
            payload.get("issuer", "")
        ):
            raise ExternalProviderError("OIDC discovery issuer does not match configuration")
        authorization_endpoint = _https_endpoint(payload, "authorization_endpoint")
        token_endpoint = _https_endpoint(payload, "token_endpoint")
        jwks_uri = _https_endpoint(payload, "jwks_uri")
        raw_userinfo = payload.get("userinfo_endpoint")
        userinfo_endpoint = None
        if raw_userinfo is not None:
            if not isinstance(raw_userinfo, str) or not _is_https_endpoint(raw_userinfo):
                raise ExternalProviderError("OIDC user information endpoint is invalid")
            userinfo_endpoint = raw_userinfo
        raw_methods = payload.get("token_endpoint_auth_methods_supported", ["client_secret_basic"])
        if not isinstance(raw_methods, list) or not all(
            isinstance(method, str) for method in raw_methods
        ):
            raise ExternalProviderError("OIDC token authentication methods are invalid")
        return OIDCMetadata(
            authorization_endpoint=authorization_endpoint,
            token_endpoint=token_endpoint,
            jwks_uri=jwks_uri,
            userinfo_endpoint=userinfo_endpoint,
            token_auth_methods=tuple(raw_methods),
        )

    async def _verified_claims(
        self, encoded_token: str, jwks_uri: str, nonce: str
    ) -> dict[str, Any]:
        key_set = await _fetch_key_set(jwks_uri)
        try:
            token = jwt.decode(encoded_token, key_set, algorithms=["RS256"])
        except InvalidKeyIdError:
            key_set = await _fetch_key_set(jwks_uri)
            try:
                token = jwt.decode(encoded_token, key_set, algorithms=["RS256"])
            except (JoseError, ValueError, TypeError) as exc:
                raise ExternalProviderError("OIDC ID token signature is invalid") from exc
        except (JoseError, ValueError, TypeError) as exc:
            raise ExternalProviderError("OIDC ID token signature is invalid") from exc
        claims = token.claims
        if not isinstance(claims, dict):
            raise ExternalProviderError("OIDC ID token claims are invalid")
        _validate_id_token_claims(
            claims,
            client_id=self.client_id,
            nonce=nonce,
            issuer_matches=self.callback_issuer_matches,
        )
        return claims


class GitHubProvider(ExternalProvider):
    """GitHub OAuth code exchange and stable account identity lookup."""

    provider_id = "github"
    display_name = "GitHub"
    issuer = GITHUB_ISSUER

    def __init__(self, *, client_id: str, client_secret: str, callback_uri: str) -> None:
        self.client_id = client_id
        self.callback_uri = callback_uri
        self._client_secret = client_secret
        self._identity_headers: dict[str, str] | None = None

    async def authorization_url(self, *, state: str, challenge: str, nonce: str | None) -> str:
        query = urlencode(
            {
                "client_id": self.client_id,
                "redirect_uri": self.callback_uri,
                "scope": "user:email",
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        return _append_query(_GITHUB_AUTHORIZE_URL, query)

    async def exchange_identity(
        self, *, code: str, verifier: str, nonce: str | None
    ) -> ExternalIdentity:
        token_response = await _request_json(
            "POST",
            _GITHUB_TOKEN_URL,
            data={
                "client_id": self.client_id,
                "client_secret": self._client_secret,
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.callback_uri,
                "code_verifier": verifier,
            },
            headers={"Accept": "application/json"},
        )
        if not isinstance(token_response, dict):
            raise ExternalProviderError("GitHub token response is not an object")
        access_token = token_response.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise ExternalProviderError("GitHub token response has no access token")
        headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        user = await _request_json("GET", _GITHUB_USER_URL, headers=headers)
        github_id = user.get("id") if isinstance(user, dict) else None
        if not isinstance(github_id, int) or isinstance(github_id, bool) or github_id < 1:
            raise ExternalProviderError("GitHub user response has no numeric id")
        self._identity_headers = headers
        return ExternalIdentity(issuer=self.issuer, subject=str(github_id), email=None)

    async def verified_email(self, identity: ExternalIdentity) -> str | None:
        """Read GitHub's private email list only for first-account creation."""
        if identity.email is not None:
            return identity.email
        if self._identity_headers is None:
            return None
        page = 1
        while True:
            payload = await _request_json(
                "GET",
                _GITHUB_EMAILS_URL,
                headers=self._identity_headers,
                params={"per_page": "100", "page": str(page)},
            )
            if not isinstance(payload, list):
                raise ExternalProviderError("GitHub email response is not an array")
            for item in payload:
                if not isinstance(item, dict):
                    continue
                email = item.get("email")
                if (
                    item.get("primary") is True
                    and item.get("verified") is True
                    and isinstance(email, str)
                    and is_valid_email(email.strip())
                ):
                    return email.strip().lower()
            if len(payload) < 100:
                return None
            page += 1


def configured_provider(config: Config, provider_id: str) -> ExternalProvider | None:
    """Build one enabled provider adapter from trusted service configuration."""
    callback_uri = f"{config.public_url}/api/conductor/auth/{provider_id}/callback"
    if provider_id == "google" and config.google is not None:
        return OIDCProvider(
            provider_id="google",
            display_name="Google",
            issuer=GOOGLE_ISSUER,
            client_id=config.google.client_id,
            client_secret=config.google.client_secret,
            callback_uri=callback_uri,
            discovery_url=_GOOGLE_DISCOVERY_URL,
            google_issuer_compatibility=True,
        )
    if provider_id == "github" and config.github is not None:
        return GitHubProvider(
            client_id=config.github.client_id,
            client_secret=config.github.client_secret,
            callback_uri=callback_uri,
        )
    if provider_id == "oidc" and config.oidc is not None:
        return OIDCProvider(
            provider_id="oidc",
            display_name=config.oidc.display_name,
            issuer=config.oidc.issuer,
            client_id=config.oidc.client_id,
            client_secret=config.oidc.client_secret,
            callback_uri=callback_uri,
            discovery_url=(f"{config.oidc.issuer.rstrip('/')}/.well-known/openid-configuration"),
        )
    return None


def pkce_challenge(verifier: str) -> str:
    """Return the base64url SHA-256 challenge for one verifier."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


async def _fetch_key_set(jwks_uri: str) -> jwk.KeySet:
    payload = await _request_json("GET", jwks_uri, headers={"Accept": "application/json"})
    if not isinstance(payload, dict) or not isinstance(payload.get("keys"), list):
        raise ExternalProviderError("OIDC key set is invalid")
    try:
        return jwk.KeySet.import_key_set(payload)
    except (JoseError, KeyError, TypeError, ValueError) as exc:
        raise ExternalProviderError("OIDC key set is invalid") from exc


def _validate_id_token_claims(
    claims: dict[str, Any],
    *,
    client_id: str,
    nonce: str,
    issuer_matches: Callable[[str], bool],
) -> None:
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject:
        raise ExternalProviderError("OIDC ID token subject is missing")
    issuer = claims.get("iss")
    if not isinstance(issuer, str) or not issuer_matches(issuer):
        raise ExternalProviderError("OIDC ID token issuer does not match")
    audiences = claims.get("aud")
    if isinstance(audiences, str):
        audience_values = [audiences]
    elif (
        isinstance(audiences, list)
        and audiences
        and all(isinstance(value, str) for value in audiences)
    ):
        audience_values = audiences
    else:
        raise ExternalProviderError("OIDC ID token audience is invalid")
    if client_id not in audience_values:
        raise ExternalProviderError("OIDC ID token audience does not include this client")
    authorized_party = claims.get("azp")
    if len(audience_values) > 1 and authorized_party is None:
        raise ExternalProviderError("OIDC ID token has multiple audiences without azp")
    if authorized_party is not None and authorized_party != client_id:
        raise ExternalProviderError("OIDC ID token azp does not match this client")
    if claims.get("nonce") != nonce:
        raise ExternalProviderError("OIDC ID token nonce does not match")
    now = int(time.time())
    expires_at = _numeric_claim(claims, "exp")
    issued_at = _numeric_claim(claims, "iat")
    if expires_at < now - _CLOCK_SKEW_SECONDS:
        raise ExternalProviderError("OIDC ID token has expired")
    if issued_at > now + _CLOCK_SKEW_SECONDS:
        raise ExternalProviderError("OIDC ID token was issued in the future")
    if "nbf" in claims and _numeric_claim(claims, "nbf") > now + _CLOCK_SKEW_SECONDS:
        raise ExternalProviderError("OIDC ID token is not active yet")


def _numeric_claim(claims: dict[str, Any], name: str) -> float:
    value = claims.get(name)
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ExternalProviderError(f"OIDC ID token {name} claim is invalid")
    numeric_value = float(value)
    if not math.isfinite(numeric_value):
        raise ExternalProviderError(f"OIDC ID token {name} claim is invalid")
    return numeric_value


def _verified_email(claims: dict[str, Any]) -> str | None:
    email = claims.get("email")
    if (
        claims.get("email_verified") is True
        and isinstance(email, str)
        and is_valid_email(email.strip())
    ):
        return email.strip().lower()
    return None


def _https_endpoint(payload: dict[str, Any], name: str) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not _is_https_endpoint(value):
        raise ExternalProviderError(f"OIDC {name} is invalid")
    return value


def _is_https_endpoint(value: str) -> bool:
    try:
        parts = urlsplit(value)
        _ = parts.port
    except ValueError:
        return False
    return (
        parts.scheme == "https"
        and parts.hostname is not None
        and parts.username is None
        and parts.password is None
        and not parts.fragment
    )


def _append_query(url: str, query: str) -> str:
    separator = "&" if urlsplit(url).query else "?"
    return f"{url}{separator}{query}"


async def _request_json(
    method: str,
    url: str,
    *,
    data: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    params: dict[str, str] | None = None,
) -> Any:
    """Make one bounded provider request and parse a successful JSON response."""
    timeout = aiohttp.ClientTimeout(total=_REQUEST_TIMEOUT_SECONDS)
    try:
        async with (
            aiohttp.ClientSession(timeout=timeout) as session,
            session.request(
                method,
                url,
                data=data,
                headers=headers,
                params=params,
                allow_redirects=False,
            ) as response,
        ):
            if response.status < 200 or response.status >= 300:
                raise ExternalProviderError("external provider returned an error")
            return await response.json(content_type=None)
    except ExternalProviderError:
        raise
    except (aiohttp.ClientError, TimeoutError, ValueError) as exc:
        raise ExternalProviderError("external provider request failed") from exc
