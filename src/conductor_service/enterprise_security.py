"""Enterprise IAM credentials and encrypted LLM endpoint secrets."""

from __future__ import annotations

import base64
import json
import secrets
import uuid
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_NONCE_BYTES = 12
_TAG_BYTES = 16
_KEY_BYTES = 32


@dataclass(frozen=True)
class EndpointEncryptionConfig:
    """The active AES-256-GCM key and all keys retained for decryption."""

    active_key_id: str
    keys: dict[str, bytes] = field(repr=False)

    def __post_init__(self) -> None:
        if self.active_key_id not in self.keys:
            raise ValueError("the active endpoint encryption key is not present")
        for key_id, key in self.keys.items():
            if not key_id or "\x00" in key_id or len(key_id.encode("utf-8")) > 128:
                raise ValueError("endpoint encryption key IDs must be 1 to 128 UTF-8 bytes")
            if len(key) != _KEY_BYTES:
                raise ValueError("endpoint encryption keys must contain exactly 32 bytes")


class EndpointCipher:
    """Encrypt and decrypt endpoint API tokens with their immutable identity as AAD."""

    def __init__(self, config: EndpointEncryptionConfig) -> None:
        self._config = config

    def encrypt(self, api_key: str, enterprise_id: str, endpoint_id: str, revision: int) -> bytes:
        key_id = self._config.active_key_id
        nonce = secrets.token_bytes(_NONCE_BYTES)
        encrypted = AESGCM(self._config.keys[key_id]).encrypt(
            nonce,
            api_key.encode("utf-8"),
            endpoint_aad(enterprise_id, endpoint_id, revision),
        )
        return key_id.encode("utf-8") + b"\x00" + nonce + encrypted

    def decrypt(self, encrypted: bytes, enterprise_id: str, endpoint_id: str, revision: int) -> str:
        key_id_bytes, separator, payload = encrypted.partition(b"\x00")
        if not separator or len(payload) <= _NONCE_BYTES + _TAG_BYTES:
            raise ValueError("invalid encrypted endpoint token")
        try:
            key_id = key_id_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("invalid endpoint encryption key ID") from exc
        key = self._config.keys.get(key_id)
        if key is None:
            raise ValueError("endpoint encryption key is unavailable")
        nonce = payload[:_NONCE_BYTES]
        ciphertext = payload[_NONCE_BYTES:]
        plaintext = AESGCM(key).decrypt(
            nonce,
            ciphertext,
            endpoint_aad(enterprise_id, endpoint_id, revision),
        )
        return plaintext.decode("utf-8")


def endpoint_aad(enterprise_id: str, endpoint_id: str, revision: int) -> bytes:
    return f"{enterprise_id}:endpoint:{endpoint_id}:{revision}".encode()


def parse_endpoint_encryption_config(
    serialized_keys: str, active_key_id: str
) -> EndpointEncryptionConfig:
    """Parse a JSON object of base64url AES keys without exposing their values."""
    try:
        values = json.loads(serialized_keys)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError("endpoint encryption keys must be a JSON object") from exc
    if not isinstance(values, dict) or not values:
        raise ValueError("endpoint encryption keys must be a non-empty JSON object")
    keys: dict[str, bytes] = {}
    for key_id, encoded in values.items():
        if not isinstance(key_id, str) or not isinstance(encoded, str):
            raise ValueError("endpoint encryption key IDs and values must be strings")
        try:
            keys[key_id] = base64.b64decode(
                encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True
            )
        except (ValueError, base64.binascii.Error) as exc:
            raise ValueError("endpoint encryption key values must use base64url") from exc
    return EndpointEncryptionConfig(active_key_id=active_key_id, keys=keys)


def new_iam_credential_token(credential_id: str) -> str:
    """Create the one-time IAM bearer value for a UUID credential row."""
    canonical_id = str(uuid.UUID(credential_id))
    random_part = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    return f"ei_{canonical_id}.{random_part}"


def is_iam_credential_token(value: str) -> bool:
    prefix, separator, random_part = value.partition(".")
    if not separator or not prefix.startswith("ei_") or len(random_part) != 43:
        return False
    try:
        uuid.UUID(prefix[3:])
        decoded = base64.b64decode(random_part + "=", altchars=b"-_", validate=True)
    except (ValueError, base64.binascii.Error):
        return False
    return len(decoded) == 32
