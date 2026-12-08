"""Configuration tests (design doc §3, §4): the public URL scheme rule and env/flag merge.

Remote entry points must be HTTPS/WSS, so plain HTTP is only accepted for
loopback hosts (localhost / 127.x / ::1) where local development runs; the
rule is enforced at load_config, the single write entry of the configuration.
"""

from __future__ import annotations

import base64
import json

import pytest

from conductor_service.config import (
    ENV_DATABASE_URL,
    ENV_ENDPOINT_ENCRYPTION_ACTIVE_KEY_ID,
    ENV_ENDPOINT_ENCRYPTION_KEYS,
    ENV_ENTERPRISE_PROVISIONER_USER_IDS,
    ENV_GITHUB_CLIENT_ID,
    ENV_GITHUB_CLIENT_SECRET,
    ENV_GITHUB_ENABLED,
    ENV_GOOGLE_CLIENT_ID,
    ENV_GOOGLE_CLIENT_SECRET,
    ENV_GOOGLE_ENABLED,
    ENV_OIDC_CLIENT_ID,
    ENV_OIDC_CLIENT_SECRET,
    ENV_OIDC_DISPLAY_NAME,
    ENV_OIDC_ENABLED,
    ENV_OIDC_ISSUER,
    ENV_RUNTIME_CPU_LIMIT_MILLICORES,
    ENV_RUNTIME_CPU_REQUEST_MILLICORES,
    ENV_RUNTIME_DEFAULT_IMAGE_ID,
    ENV_RUNTIME_MEMORY_LIMIT_MIB,
    ENV_RUNTIME_MEMORY_REQUEST_MIB,
    ENV_RUNTIME_NAMESPACE_PREFIX,
    ENV_RUNTIME_OFFICIAL_IMAGES,
    ENV_RUNTIME_STORAGE_CLASS,
    ENV_RUNTIME_STORAGE_SIZE_GIB,
    load_config,
    public_origin_of,
    validate_public_url,
)

PROVIDER_ENV_NAMES = (
    ENV_GOOGLE_ENABLED,
    ENV_GOOGLE_CLIENT_ID,
    ENV_GOOGLE_CLIENT_SECRET,
    ENV_GITHUB_ENABLED,
    ENV_GITHUB_CLIENT_ID,
    ENV_GITHUB_CLIENT_SECRET,
    ENV_OIDC_ENABLED,
    ENV_OIDC_ISSUER,
    ENV_OIDC_CLIENT_ID,
    ENV_OIDC_CLIENT_SECRET,
    ENV_OIDC_DISPLAY_NAME,
    ENV_ENTERPRISE_PROVISIONER_USER_IDS,
    ENV_ENDPOINT_ENCRYPTION_KEYS,
    ENV_ENDPOINT_ENCRYPTION_ACTIVE_KEY_ID,
    ENV_RUNTIME_DEFAULT_IMAGE_ID,
    ENV_RUNTIME_OFFICIAL_IMAGES,
    ENV_RUNTIME_NAMESPACE_PREFIX,
    ENV_RUNTIME_STORAGE_CLASS,
    ENV_RUNTIME_STORAGE_SIZE_GIB,
    ENV_RUNTIME_CPU_REQUEST_MILLICORES,
    ENV_RUNTIME_CPU_LIMIT_MILLICORES,
    ENV_RUNTIME_MEMORY_REQUEST_MIB,
    ENV_RUNTIME_MEMORY_LIMIT_MIB,
)


def _official_images(image_id: str) -> str:
    return json.dumps(
        [
            {
                "id": image_id,
                "name": "Official amd64",
                "reference": "registry.example.test/runtime@sha256:" + "a" * 64,
                "architecture": "amd64",
                "runtime_contract_version": 1,
                "podium_version": "1.0.0",
                "baton_version": "1.0.0",
                "provider_versions": {"codex": "1.0.0", "opencode": "2.0.0"},
                "layer_digests": ["sha256:" + "b" * 64],
                "rootfs_diff_ids": ["sha256:" + "c" * 64],
                "entrypoint": ["/opt/conductor/bin/runtime-start"],
                "user": "10001:10001",
                "env": {"PATH": "/opt/conductor/providers:/usr/bin"},
                "volumes": [],
            }
        ]
    )


@pytest.fixture(autouse=True)
def clear_provider_environment(monkeypatch) -> None:
    """Keep provider configuration tests independent of the process environment."""
    monkeypatch.setenv(ENV_DATABASE_URL, "postgresql://test:test@localhost/conductor_test")
    for name in PROVIDER_ENV_NAMES:
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize(
    "url",
    [
        "https://conductor.example.com",
        "http://127.0.0.1:8420",
        "http://127.168.1.2:8420",
        "http://localhost:8420",
        "http://[::1]:8420",
    ],
)
def test_validate_public_url_accepts_https_and_loopback_http(url: str) -> None:
    """HTTPS everywhere; plain HTTP only for the localhost name and loopback IP literals."""
    validate_public_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://conductor.example.com",
        "http://conductor.example.com:8443",
        "ftp://conductor.example.com",
        # Domain names that merely look like loopback addresses are still
        # domains: only the localhost name and IP literals count as loopback.
        "http://127.example.com:8420",
        "http://sub.localhost:8420",
    ],
)
def test_validate_public_url_rejects_plain_http_sites(url: str) -> None:
    """A non-loopback plain-HTTP address cannot become the public origin (design doc §3)."""
    with pytest.raises(ValueError, match="HTTPS"):
        validate_public_url(url)


def test_load_config_rejects_plain_http_site(tmp_path, monkeypatch) -> None:
    """load_config fails fast when the environment carries a plain-HTTP site origin."""
    monkeypatch.setenv("CONDUCTOR_SERVICE_PUBLIC_URL", "http://conductor.example.com")
    with pytest.raises(ValueError, match="HTTPS"):
        load_config()


def test_load_config_defaults_to_loopback_http(tmp_path, monkeypatch) -> None:
    """Without configuration the service defaults to the loopback development origin."""
    for name in (
        "CONDUCTOR_SERVICE_PUBLIC_URL",
        "CONDUCTOR_SERVICE_HOST",
        "CONDUCTOR_SERVICE_PORT",
    ):
        monkeypatch.delenv(name, raising=False)
    config = load_config()
    assert config.public_url == "http://127.0.0.1:8420"
    assert config.public_origin == "http://127.0.0.1:8420"


def test_load_config_accepts_https_public_url(tmp_path) -> None:
    """An HTTPS origin passes through with its origin form normalized."""
    config = load_config(
        cli_port=8443,
        cli_public_url="https://conductor.example.com",
    )
    assert config.public_url == "https://conductor.example.com"
    assert config.public_origin == "https://conductor.example.com"
    assert config.database_url == "postgresql://test:test@localhost/conductor_test"
    assert "test:test" not in repr(config)


def test_load_config_requires_database_url(monkeypatch) -> None:
    """The service cannot start without an injected PostgreSQL URL."""
    monkeypatch.delenv(ENV_DATABASE_URL)
    with pytest.raises(ValueError, match=ENV_DATABASE_URL):
        load_config()


@pytest.mark.parametrize(
    "database_url",
    ["", "sqlite:///local.db", "postgresql:///missing-host", "not-a-url"],
)
def test_load_config_rejects_invalid_database_url(monkeypatch, database_url: str) -> None:
    """Only a non-empty PostgreSQL URL with a host is accepted."""
    monkeypatch.setenv(ENV_DATABASE_URL, database_url)
    with pytest.raises(ValueError, match=ENV_DATABASE_URL) as info:
        load_config()
    if database_url:
        assert database_url not in str(info.value)


def test_load_config_rejects_url_with_path_or_query(tmp_path) -> None:
    """The public URL is an origin only: no path, query or fragment (design doc §4)."""
    with pytest.raises(ValueError, match="path"):
        load_config(cli_public_url="https://conductor.example.com/site")


def test_public_origin_normalizes_explicit_and_default_ports() -> None:
    """Origin comparison input: default ports dropped, explicit ports kept, host lowercased."""
    assert public_origin_of("https://Conductor.Example.com") == "https://conductor.example.com"
    assert public_origin_of("https://conductor.example.com:8443") == (
        "https://conductor.example.com:8443"
    )
    assert public_origin_of("http://localhost") == "http://localhost"


@pytest.mark.parametrize(
    ("google_enabled", "github_enabled", "oidc_enabled"),
    [
        (False, False, False),
        (False, False, True),
        (False, True, False),
        (False, True, True),
        (True, False, False),
        (True, False, True),
        (True, True, False),
        (True, True, True),
    ],
)
def test_provider_switches_are_independent(
    tmp_path, monkeypatch, google_enabled: bool, github_enabled: bool, oidc_enabled: bool
) -> None:
    """Every combination enables only its selected provider groups."""
    values = {
        ENV_GOOGLE_ENABLED: str(google_enabled),
        ENV_GOOGLE_CLIENT_ID: "google-client",
        ENV_GOOGLE_CLIENT_SECRET: "google-secret",
        ENV_GITHUB_ENABLED: str(github_enabled),
        ENV_GITHUB_CLIENT_ID: "github-client",
        ENV_GITHUB_CLIENT_SECRET: "github-secret",
        ENV_OIDC_ENABLED: str(oidc_enabled),
        ENV_OIDC_ISSUER: "https://id.example.org/realms/team",
        ENV_OIDC_CLIENT_ID: "oidc-client",
        ENV_OIDC_CLIENT_SECRET: "oidc-secret",
        ENV_OIDC_DISPLAY_NAME: "Team SSO",
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)

    config = load_config()

    assert (config.google is not None) is google_enabled
    assert (config.github is not None) is github_enabled
    assert (config.oidc is not None) is oidc_enabled
    assert config.google_enabled is google_enabled
    assert config.github_enabled is github_enabled
    assert config.oidc_enabled is oidc_enabled
    assert "google-secret" not in repr(config)
    assert "github-secret" not in repr(config)
    assert "oidc-secret" not in repr(config)


def test_provider_switches_default_to_disabled(tmp_path) -> None:
    """Password-only deployments need no external provider variables."""
    config = load_config()
    assert config.google is None
    assert config.github is None
    assert config.oidc is None


def test_disabled_providers_ignore_their_other_values(tmp_path, monkeypatch) -> None:
    """Residual fields do not configure or validate a disabled provider."""
    for name in (ENV_GOOGLE_ENABLED, ENV_GITHUB_ENABLED, ENV_OIDC_ENABLED):
        monkeypatch.setenv(name, " false ")
    monkeypatch.setenv(ENV_GOOGLE_CLIENT_SECRET, "")
    monkeypatch.setenv(ENV_GITHUB_CLIENT_ID, "")
    monkeypatch.setenv(ENV_OIDC_ISSUER, "http://invalid.example")
    monkeypatch.setenv(ENV_OIDC_DISPLAY_NAME, "\n")

    config = load_config()

    assert config.google is None
    assert config.github is None
    assert config.oidc is None


@pytest.mark.parametrize("name", [ENV_GOOGLE_ENABLED, ENV_GITHUB_ENABLED, ENV_OIDC_ENABLED])
@pytest.mark.parametrize("value", ["", "yes", "1"])
def test_provider_switch_rejects_invalid_boolean(
    tmp_path, monkeypatch, name: str, value: str
) -> None:
    """An explicit provider switch accepts only true or false."""
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=name):
        load_config()


@pytest.mark.parametrize(
    ("enabled_name", "present_values", "missing_name"),
    [
        (
            ENV_GOOGLE_ENABLED,
            {ENV_GOOGLE_CLIENT_SECRET: "configured-private-value"},
            ENV_GOOGLE_CLIENT_ID,
        ),
        (
            ENV_GITHUB_ENABLED,
            {ENV_GITHUB_CLIENT_ID: "configured-client-value"},
            ENV_GITHUB_CLIENT_SECRET,
        ),
        (
            ENV_OIDC_ENABLED,
            {
                ENV_OIDC_ISSUER: "https://id.example.org",
                ENV_OIDC_CLIENT_ID: "configured-client-value",
            },
            ENV_OIDC_CLIENT_SECRET,
        ),
    ],
)
def test_enabled_provider_requires_its_own_fields(
    tmp_path,
    monkeypatch,
    enabled_name: str,
    present_values: dict[str, str],
    missing_name: str,
) -> None:
    """A provider fails configuration when one of its enabled fields is missing."""
    monkeypatch.setenv(enabled_name, "true")
    for name, value in present_values.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=missing_name) as info:
        load_config()
    assert all(value not in str(info.value) for value in present_values.values())


@pytest.mark.parametrize(
    "issuer",
    [
        "http://id.example.org",
        "id.example.org",
        "https://user@id.example.org",
        "https://id.example.org?tenant=team",
        "https://id.example.org?",
        "https://id.example.org#team",
        "https://id.example.org#",
        "https://id.example.org:bad",
        "https://[invalid",
        " https://id.example.org",
        "https://id.example.org/team name",
    ],
)
def test_oidc_issuer_requires_absolute_https_url(tmp_path, monkeypatch, issuer: str) -> None:
    """The private issuer is trusted only in the documented HTTPS URL form."""
    monkeypatch.setenv(ENV_OIDC_ENABLED, "true")
    monkeypatch.setenv(ENV_OIDC_ISSUER, issuer)
    monkeypatch.setenv(ENV_OIDC_CLIENT_ID, "client")
    monkeypatch.setenv(ENV_OIDC_CLIENT_SECRET, "secret")
    with pytest.raises(ValueError, match=ENV_OIDC_ISSUER):
        load_config()


def test_oidc_display_name_is_trimmed_and_defaults_to_sso(tmp_path, monkeypatch) -> None:
    """The optional label has a stable default and removes surrounding whitespace."""
    monkeypatch.setenv(ENV_OIDC_ENABLED, "true")
    monkeypatch.setenv(ENV_OIDC_ISSUER, "https://id.example.org/realms/team")
    monkeypatch.setenv(ENV_OIDC_CLIENT_ID, "client")
    monkeypatch.setenv(ENV_OIDC_CLIENT_SECRET, "secret")
    assert load_config().oidc.display_name == "SSO"

    monkeypatch.setenv(ENV_OIDC_DISPLAY_NAME, "  Team SSO  ")
    oidc = load_config().oidc
    assert oidc is not None and oidc.display_name == "Team SSO"


@pytest.mark.parametrize("display_name", ["", "   ", "line\nbreak", "x" * 65])
def test_oidc_display_name_rejects_invalid_text(tmp_path, monkeypatch, display_name: str) -> None:
    """The private provider label is short plain text."""
    monkeypatch.setenv(ENV_OIDC_ENABLED, "true")
    monkeypatch.setenv(ENV_OIDC_ISSUER, "https://id.example.org")
    monkeypatch.setenv(ENV_OIDC_CLIENT_ID, "client")
    monkeypatch.setenv(ENV_OIDC_CLIENT_SECRET, "secret")
    monkeypatch.setenv(ENV_OIDC_DISPLAY_NAME, display_name)
    with pytest.raises(ValueError, match=ENV_OIDC_DISPLAY_NAME):
        load_config()


def test_enterprise_security_configuration_is_validated_and_redacted(monkeypatch) -> None:
    provisioner_id = "30df2ab8-3c7b-4018-95cf-fd4d1222c87f"
    encoded_key = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b"=").decode()
    monkeypatch.setenv(ENV_ENTERPRISE_PROVISIONER_USER_IDS, provisioner_id)
    monkeypatch.setenv(ENV_ENDPOINT_ENCRYPTION_KEYS, json.dumps({"current": encoded_key}))
    monkeypatch.setenv(ENV_ENDPOINT_ENCRYPTION_ACTIVE_KEY_ID, "current")

    config = load_config()

    assert config.enterprise_provisioner_user_ids == frozenset({provisioner_id})
    assert config.endpoint_encryption is not None
    assert config.endpoint_encryption.keys["current"] == bytes(range(32))
    assert encoded_key not in repr(config)


def test_enterprise_runtime_configuration_requires_complete_protected_values(monkeypatch) -> None:
    image_id = "30df2ab8-3c7b-4018-95cf-fd4d1222c87f"
    values = {
        ENV_RUNTIME_DEFAULT_IMAGE_ID: image_id,
        ENV_RUNTIME_OFFICIAL_IMAGES: _official_images(image_id),
        ENV_RUNTIME_NAMESPACE_PREFIX: "conductor-enterprise",
        ENV_RUNTIME_STORAGE_CLASS: "rwx-storage",
        ENV_RUNTIME_STORAGE_SIZE_GIB: "20",
        ENV_RUNTIME_CPU_REQUEST_MILLICORES: "500",
        ENV_RUNTIME_CPU_LIMIT_MILLICORES: "1000",
        ENV_RUNTIME_MEMORY_REQUEST_MIB: "512",
        ENV_RUNTIME_MEMORY_LIMIT_MIB: "1024",
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)

    runtime = load_config().enterprise_runtime

    assert runtime is not None
    assert runtime.default_image_id == image_id
    assert runtime.storage_class == "rwx-storage"
    assert runtime.storage_size_gib == 20
    assert runtime.official_images[0].provider_versions["codex"] == "1.0.0"


def test_enterprise_runtime_configuration_rejects_partial_values(monkeypatch) -> None:
    monkeypatch.setenv(ENV_RUNTIME_STORAGE_CLASS, "")
    with pytest.raises(ValueError, match=ENV_RUNTIME_DEFAULT_IMAGE_ID):
        load_config()


@pytest.mark.parametrize(
    ("keys", "active"),
    [
        (None, "current"),
        ("{}", None),
        ("{}", "current"),
        ('{"current":"invalid"}', "current"),
    ],
)
def test_invalid_endpoint_encryption_configuration_is_rejected(
    monkeypatch, keys: str | None, active: str | None
) -> None:
    if keys is not None:
        monkeypatch.setenv(ENV_ENDPOINT_ENCRYPTION_KEYS, keys)
    if active is not None:
        monkeypatch.setenv(ENV_ENDPOINT_ENCRYPTION_ACTIVE_KEY_ID, active)
    with pytest.raises(ValueError, match="ENCRYPTION|endpoint encryption"):
        load_config()
