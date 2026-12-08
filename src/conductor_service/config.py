"""Service configuration: environment variables plus CLI flags (flags win).

Names follow the podium convention (``PODIUM_*``): everything the service
reads comes from ``CONDUCTOR_SERVICE_*``. ``public_url`` is the origin users
reach the site on; it feeds verification URLs, the per-service ``web_url`` /
``app_base_url`` values, and the Origin check for state-changing browser
requests (design doc §3, §4). Remote entry points must be HTTPS/WSS
(design doc §3), so ``load_config`` rejects plain-HTTP addresses for any
non-loopback host; HTTP stays available for local development on
localhost / 127.x / ::1 only. The rule is enforced here, at the single
write entry of the configuration.

Usage examples:
    config = load_config(cli_port=8420)
    config = load_config()  # all values from the environment / defaults
"""

from __future__ import annotations

import ipaddress
import os
import unicodedata
import uuid
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from conductor_service.enterprise_security import (
    EndpointEncryptionConfig,
    parse_endpoint_encryption_config,
)

ENV_DATABASE_URL = "CONDUCTOR_SERVICE_DATABASE_URL"
ENV_HOST = "CONDUCTOR_SERVICE_HOST"
ENV_PORT = "CONDUCTOR_SERVICE_PORT"
ENV_PUBLIC_URL = "CONDUCTOR_SERVICE_PUBLIC_URL"
ENV_GOOGLE_ENABLED = "CONDUCTOR_SERVICE_GOOGLE_ENABLED"
ENV_GOOGLE_CLIENT_ID = "CONDUCTOR_SERVICE_GOOGLE_CLIENT_ID"
ENV_GOOGLE_CLIENT_SECRET = "CONDUCTOR_SERVICE_GOOGLE_CLIENT_SECRET"
ENV_GITHUB_ENABLED = "CONDUCTOR_SERVICE_GITHUB_ENABLED"
ENV_GITHUB_CLIENT_ID = "CONDUCTOR_SERVICE_GITHUB_CLIENT_ID"
ENV_GITHUB_CLIENT_SECRET = "CONDUCTOR_SERVICE_GITHUB_CLIENT_SECRET"
ENV_OIDC_ENABLED = "CONDUCTOR_SERVICE_OIDC_ENABLED"
ENV_OIDC_ISSUER = "CONDUCTOR_SERVICE_OIDC_ISSUER"
ENV_OIDC_CLIENT_ID = "CONDUCTOR_SERVICE_OIDC_CLIENT_ID"
ENV_OIDC_CLIENT_SECRET = "CONDUCTOR_SERVICE_OIDC_CLIENT_SECRET"
ENV_OIDC_DISPLAY_NAME = "CONDUCTOR_SERVICE_OIDC_DISPLAY_NAME"
ENV_ENTERPRISE_PROVISIONER_USER_IDS = "CONDUCTOR_SERVICE_ENTERPRISE_PROVISIONER_USER_IDS"
ENV_ENDPOINT_ENCRYPTION_KEYS = "CONDUCTOR_SERVICE_ENDPOINT_ENCRYPTION_KEYS"
ENV_ENDPOINT_ENCRYPTION_ACTIVE_KEY_ID = "CONDUCTOR_SERVICE_ENDPOINT_ENCRYPTION_ACTIVE_KEY_ID"
ENV_RUNTIME_DEFAULT_IMAGE_ID = "CONDUCTOR_SERVICE_DEFAULT_RUNTIME_IMAGE_ID"
ENV_RUNTIME_NAMESPACE_PREFIX = "CONDUCTOR_SERVICE_ENTERPRISE_NAMESPACE_PREFIX"
ENV_RUNTIME_STORAGE_CLASS = "PODIUM_STATE_STORAGE_CLASS"
ENV_RUNTIME_STORAGE_SIZE_GIB = "PODIUM_STATE_STORAGE_SIZE_GIB"
ENV_RUNTIME_CPU_REQUEST_MILLICORES = "PODIUM_CPU_REQUEST_MILLICORES"
ENV_RUNTIME_CPU_LIMIT_MILLICORES = "PODIUM_CPU_LIMIT_MILLICORES"
ENV_RUNTIME_MEMORY_REQUEST_MIB = "PODIUM_MEMORY_REQUEST_MIB"
ENV_RUNTIME_MEMORY_LIMIT_MIB = "PODIUM_MEMORY_LIMIT_MIB"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8420
DEFAULT_PUBLIC_URL_HOST = "127.0.0.1"


@dataclass(frozen=True)
class OAuthClientConfig:
    """Credentials for one enabled Google or GitHub OAuth client."""

    client_id: str
    client_secret: str = field(repr=False)


@dataclass(frozen=True)
class OIDCClientConfig:
    """Trusted settings for the enabled private OIDC provider."""

    issuer: str
    client_id: str
    client_secret: str = field(repr=False)
    display_name: str


@dataclass(frozen=True)
class EnterpriseRuntimeConfig:
    """Protected defaults used to declare one enterprise runtime cluster."""

    default_image_id: str
    namespace_prefix: str
    storage_class: str
    storage_size_gib: int
    cpu_request_millicores: int
    cpu_limit_millicores: int
    memory_request_mib: int
    memory_limit_mib: int


@dataclass(frozen=True)
class Config:
    """Immutable runtime settings for one service process."""

    host: str
    port: int
    database_url: str = field(repr=False)
    public_url: str
    google: OAuthClientConfig | None = None
    github: OAuthClientConfig | None = None
    oidc: OIDCClientConfig | None = None
    enterprise_provisioner_user_ids: frozenset[str] = frozenset()
    endpoint_encryption: EndpointEncryptionConfig | None = field(default=None, repr=False)
    enterprise_runtime: EnterpriseRuntimeConfig | None = None

    @property
    def public_origin(self) -> str:
        """The scheme://host[:port] origin used for Origin checks and absolute URLs."""
        return public_origin_of(self.public_url)

    @property
    def google_enabled(self) -> bool:
        """Whether the Google provider has a complete enabled configuration."""
        return self.google is not None

    @property
    def github_enabled(self) -> bool:
        """Whether the GitHub provider has a complete enabled configuration."""
        return self.github is not None

    @property
    def oidc_enabled(self) -> bool:
        """Whether the private OIDC provider has a complete enabled configuration."""
        return self.oidc is not None


def is_loopback_host(hostname: str) -> bool:
    """The hosts plain HTTP is allowed for: the localhost name and loopback IP literals.

    The check parses the host as an IP address literal (ipaddress module), so
    a domain like ``127.example.com`` never passes as loopback: ``is_loopback``
    answers the address family question exactly and rejects every non-IP name.
    """
    if hostname == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def public_origin_of(url: str) -> str:
    """The origin part of a URL; raises ValueError when unusable as a site origin."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"not a usable site origin: {url}")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"invalid port in site origin: {url}") from exc
    if port is None:
        return f"{parts.scheme}://{parts.hostname.lower()}"
    return f"{parts.scheme}://{parts.hostname.lower()}:{port}"


def validate_public_url(public_url: str) -> None:
    """The public URL shape and scheme rules (design doc §3, §4); raises ValueError.

    HTTPS is required for every non-loopback host because the browser
    session cookie, the device confirmation link and the app base URLs all
    flow through this origin; loopback hosts may use plain HTTP for local
    development.
    """
    parts = urlsplit(public_url)
    if parts.scheme != "https" and not is_loopback_host(parts.hostname or ""):
        raise ValueError(
            f"the public URL must use HTTPS for non-loopback hosts (got {public_url});"
            " plain HTTP is only allowed for localhost / 127.x / ::1 development"
        )


def same_origin(origin: str, site_url: str) -> bool:
    """Origin equality with default ports normalized (design doc §4).

    State-changing browser requests and WebSocket handshakes that carry the
    session cookie must come from the conductor site itself; this is the one
    implementation shared by the middleware and the proxy WebSocket handler.
    """
    origin_parts = _origin_parts(origin)
    site_parts = _origin_parts(site_url)
    return origin_parts is not None and origin_parts == site_parts


def _origin_parts(url: str) -> tuple[str, str, int] | None:
    """(scheme, lowercased host, effective port) of an origin URL; None when unusable."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    return (parts.scheme, parts.hostname.lower(), port)


def _enabled_from_env(name: str) -> bool:
    """Read one provider switch; an omitted switch is disabled."""
    raw = os.environ.get(name)
    if raw is None:
        return False
    value = raw.strip().lower()
    if value == "true":
        return True
    if value == "false":
        return False
    raise ValueError(f"{name} must be true or false")


def _required_env(name: str) -> str:
    """Read a non-empty setting for an enabled provider without exposing its value."""
    value = os.environ.get(name)
    if value is None or not value.strip():
        raise ValueError(f"{name} is required when its provider is enabled")
    return value


def _oauth_client_from_env(
    enabled_name: str, client_id_name: str, client_secret_name: str
) -> OAuthClientConfig | None:
    """Read one independent Google or GitHub provider group."""
    if not _enabled_from_env(enabled_name):
        return None
    return OAuthClientConfig(
        client_id=_required_env(client_id_name),
        client_secret=_required_env(client_secret_name),
    )


def _oidc_client_from_env() -> OIDCClientConfig | None:
    """Read and validate the private OIDC provider group when enabled."""
    if not _enabled_from_env(ENV_OIDC_ENABLED):
        return None
    issuer = _required_env(ENV_OIDC_ISSUER)
    validate_oidc_issuer(issuer)
    raw_display_name = os.environ.get(ENV_OIDC_DISPLAY_NAME, "SSO")
    display_name = raw_display_name.strip()
    if not 1 <= len(display_name) <= 64 or any(
        unicodedata.category(character) == "Cc" for character in display_name
    ):
        raise ValueError(
            f"{ENV_OIDC_DISPLAY_NAME} must contain 1 to 64 characters without control characters"
        )
    return OIDCClientConfig(
        issuer=issuer,
        client_id=_required_env(ENV_OIDC_CLIENT_ID),
        client_secret=_required_env(ENV_OIDC_CLIENT_SECRET),
        display_name=display_name,
    )


def _enterprise_provisioner_ids_from_env() -> frozenset[str]:
    raw = os.environ.get(ENV_ENTERPRISE_PROVISIONER_USER_IDS, "")
    values: set[str] = set()
    for item in raw.split(","):
        candidate = item.strip()
        if not candidate:
            continue
        try:
            values.add(str(uuid.UUID(candidate)))
        except ValueError as exc:
            raise ValueError(
                f"{ENV_ENTERPRISE_PROVISIONER_USER_IDS} must contain comma-separated UUIDs"
            ) from exc
    return frozenset(values)


def _endpoint_encryption_from_env() -> EndpointEncryptionConfig | None:
    serialized_keys = os.environ.get(ENV_ENDPOINT_ENCRYPTION_KEYS)
    active_key_id = os.environ.get(ENV_ENDPOINT_ENCRYPTION_ACTIVE_KEY_ID)
    if serialized_keys is None and active_key_id is None:
        return None
    if not serialized_keys or not active_key_id:
        raise ValueError(
            f"{ENV_ENDPOINT_ENCRYPTION_KEYS} and {ENV_ENDPOINT_ENCRYPTION_ACTIVE_KEY_ID}"
            " must be set together"
        )
    try:
        return parse_endpoint_encryption_config(serialized_keys, active_key_id)
    except ValueError as exc:
        raise ValueError("invalid endpoint encryption configuration") from exc


def _positive_int_env(name: str) -> int:
    raw = _required_env(name)
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive integer") from exc
    if value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


def _enterprise_runtime_from_env() -> EnterpriseRuntimeConfig | None:
    names = (
        ENV_RUNTIME_DEFAULT_IMAGE_ID,
        ENV_RUNTIME_NAMESPACE_PREFIX,
        ENV_RUNTIME_STORAGE_CLASS,
        ENV_RUNTIME_STORAGE_SIZE_GIB,
        ENV_RUNTIME_CPU_REQUEST_MILLICORES,
        ENV_RUNTIME_CPU_LIMIT_MILLICORES,
        ENV_RUNTIME_MEMORY_REQUEST_MIB,
        ENV_RUNTIME_MEMORY_LIMIT_MIB,
    )
    if not any(name in os.environ for name in names):
        return None
    default_image = _required_env(ENV_RUNTIME_DEFAULT_IMAGE_ID)
    try:
        default_image_id = str(uuid.UUID(default_image))
    except ValueError as exc:
        raise ValueError(f"{ENV_RUNTIME_DEFAULT_IMAGE_ID} must be a UUID") from exc
    namespace_prefix = _required_env(ENV_RUNTIME_NAMESPACE_PREFIX)
    if (
        not 1 <= len(namespace_prefix) <= 40
        or namespace_prefix.strip("abcdefghijklmnopqrstuvwxyz0123456789-")
        or not namespace_prefix[0].isalnum()
        or not namespace_prefix[-1].isalnum()
    ):
        raise ValueError(f"{ENV_RUNTIME_NAMESPACE_PREFIX} must be a lowercase DNS label prefix")
    storage_class = _required_env(ENV_RUNTIME_STORAGE_CLASS)
    storage_size_gib = _positive_int_env(ENV_RUNTIME_STORAGE_SIZE_GIB)
    cpu_request = _positive_int_env(ENV_RUNTIME_CPU_REQUEST_MILLICORES)
    cpu_limit = _positive_int_env(ENV_RUNTIME_CPU_LIMIT_MILLICORES)
    memory_request = _positive_int_env(ENV_RUNTIME_MEMORY_REQUEST_MIB)
    memory_limit = _positive_int_env(ENV_RUNTIME_MEMORY_LIMIT_MIB)
    if cpu_request > cpu_limit:
        raise ValueError("runtime CPU request must not exceed its limit")
    if memory_request > memory_limit:
        raise ValueError("runtime memory request must not exceed its limit")
    return EnterpriseRuntimeConfig(
        default_image_id=default_image_id,
        namespace_prefix=namespace_prefix,
        storage_class=storage_class,
        storage_size_gib=storage_size_gib,
        cpu_request_millicores=cpu_request,
        cpu_limit_millicores=cpu_limit,
        memory_request_mib=memory_request,
        memory_limit_mib=memory_limit,
    )


def validate_oidc_issuer(issuer: str) -> None:
    """Require an absolute HTTPS issuer without user information, query or fragment."""
    try:
        parts = urlsplit(issuer)
        _ = parts.port
        hostname = parts.hostname
    except ValueError as exc:
        raise ValueError(f"{ENV_OIDC_ISSUER} must be a valid absolute HTTPS URL") from exc
    if (
        parts.scheme != "https"
        or not hostname
        or any(character.isspace() for character in issuer)
        or "?" in issuer
        or "#" in issuer
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
    ):
        raise ValueError(
            f"{ENV_OIDC_ISSUER} must be an absolute HTTPS URL without user information,"
            " query or fragment"
        )


def load_config(
    cli_host: str | None = None,
    cli_port: int | None = None,
    cli_public_url: str | None = None,
) -> Config:
    """Merge CLI flags over environment variables over defaults and validate the result."""
    google = _oauth_client_from_env(
        ENV_GOOGLE_ENABLED, ENV_GOOGLE_CLIENT_ID, ENV_GOOGLE_CLIENT_SECRET
    )
    github = _oauth_client_from_env(
        ENV_GITHUB_ENABLED, ENV_GITHUB_CLIENT_ID, ENV_GITHUB_CLIENT_SECRET
    )
    oidc = _oidc_client_from_env()
    enterprise_provisioner_user_ids = _enterprise_provisioner_ids_from_env()
    endpoint_encryption = _endpoint_encryption_from_env()
    enterprise_runtime = _enterprise_runtime_from_env()
    database_url = os.environ.get(ENV_DATABASE_URL)
    if database_url is None or not database_url.strip():
        raise ValueError(f"{ENV_DATABASE_URL} is required")
    try:
        database_parts = urlsplit(database_url)
    except ValueError as exc:
        raise ValueError(f"{ENV_DATABASE_URL} must be a valid PostgreSQL URL") from exc
    if database_parts.scheme not in ("postgresql", "postgres") or not database_parts.hostname:
        raise ValueError(f"{ENV_DATABASE_URL} must be a valid PostgreSQL URL")
    host = cli_host or os.environ.get(ENV_HOST) or DEFAULT_HOST
    port = cli_port
    if port is None:
        raw = os.environ.get(ENV_PORT)
        port = int(raw) if raw else DEFAULT_PORT
    port = int(port)
    public_url = cli_public_url or os.environ.get(ENV_PUBLIC_URL)
    if not public_url:
        public_url = f"http://{DEFAULT_PUBLIC_URL_HOST}:{port}"
    public_origin_of(public_url)  # fail fast on a malformed value
    validate_public_url(public_url)
    url_parts = urlsplit(public_url)
    if url_parts.path not in ("", "/") or url_parts.query or url_parts.fragment:
        raise ValueError("the public URL must not contain a path, query or fragment")
    return Config(
        host=host,
        port=port,
        database_url=database_url,
        public_url=public_url.rstrip("/"),
        google=google,
        github=github,
        oidc=oidc,
        enterprise_provisioner_user_ids=enterprise_provisioner_user_ids,
        endpoint_encryption=endpoint_encryption,
        enterprise_runtime=enterprise_runtime,
    )
