"""Password hashing and credential material generation (design doc §5).

- Passwords use the standard library ``hashlib.scrypt`` with a random 16-byte
  salt, n=32768, r=8, p=1, dklen=32. Salt and digest are stored separately;
  the plaintext never is.
- Every bearer credential (web session, app token, reverse token, client token, device and
  user codes) is generated from cryptographically secure randomness and only
  its SHA-256 digest is stored; the raw value exists at issuance time only.

scrypt with n=32768, r=8 needs 32 MiB of working memory, which sits exactly
at OpenSSL's default allocation cap; ``maxmem`` is raised explicitly so the
parameters from the design doc work on every build.

Usage examples:
    salt, digest = hash_password("password-12-chars")
    ok = verify_password("password-12-chars", salt, digest)
    digest = sha256_digest(token)  # store this, never the token itself
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

_SCRYPT_N = 32768
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SCRYPT_MAXMEM = 64 * 1024 * 1024

SALT_BYTES = 16
_TOKEN_BYTES = 32
_USER_CODE_LENGTH = 8

# Digits and letters without I/L/O/0/1 so a user can copy the code off the
# podium screen without mistaking look-alike characters.
_USER_CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

# Fixed dummy salt/digest pair: verifying an unknown email still pays one
# scrypt run so response timing does not reveal whether the account exists.
_DUMMY_SALT = bytes(range(SALT_BYTES))
_DUMMY_HASH = bytes(range(_SCRYPT_DKLEN))


def _scrypt(password: bytes, salt: bytes) -> bytes:
    return hashlib.scrypt(
        password,
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
        maxmem=_SCRYPT_MAXMEM,
    )


def hash_password(password: str) -> tuple[bytes, bytes]:
    """Derive (salt, digest) for a new password."""
    salt = secrets.token_bytes(SALT_BYTES)
    digest = _scrypt(password.encode("utf-8"), salt)
    return salt, digest


def verify_password(password: str, salt: bytes, expected: bytes) -> bool:
    """Constant-time password check against the stored salt and digest."""
    return hmac.compare_digest(_scrypt(password.encode("utf-8"), salt), expected)


def verify_unknown_user(password: str) -> None:
    """Burn one scrypt run for an unknown email so login timing stays uniform."""
    verify_password(password, _DUMMY_SALT, _DUMMY_HASH)


def sha256_digest(value: str) -> bytes:
    """The stored form of a bearer credential (design doc §5: digest only)."""
    return hashlib.sha256(value.encode("utf-8")).digest()


def _urlsafe_token(nbytes: int) -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(nbytes)).rstrip(b"=").decode("ascii")


def is_urlsafe_token_32(value: str) -> bool:
    """Whether value is the canonical unpadded base64url form of 32 bytes."""
    if not isinstance(value, str) or len(value) != 43:
        return False
    try:
        decoded = base64.b64decode(value + "=", altchars=b"-_", validate=True)
    except (ValueError, base64.binascii.Error):
        return False
    return len(decoded) == _TOKEN_BYTES and _urlsafe_encode(decoded) == value


def _urlsafe_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def new_web_session_token() -> str:
    """A browser session credential (stored as SHA-256 digest, 7-day expiry)."""
    return _urlsafe_token(_TOKEN_BYTES)


def new_external_account_password() -> str:
    """A random password stored only as a digest for an external-only account."""
    return _urlsafe_token(_TOKEN_BYTES)


def new_external_login_token() -> str:
    """A 32-byte URL-safe value for external login state, binding, PKCE or nonce."""
    return _urlsafe_token(_TOKEN_BYTES)


def new_app_login_code() -> str:
    """A one-time App login code returned through the fixed App callback."""
    return _urlsafe_token(_TOKEN_BYTES)


def new_app_token() -> str:
    """A PAT stored as a SHA-256 digest with a 30-day expiry."""
    return _urlsafe_token(_TOKEN_BYTES)


def new_reverse_token() -> str:
    """A credential used by one podium to open its reverse connection."""
    return _urlsafe_token(_TOKEN_BYTES)


def new_client_token() -> str:
    """A short-lived credential used by one client to access one service."""
    return _urlsafe_token(_TOKEN_BYTES)


def new_device_code() -> str:
    """The long authorization code podium polls with (32 random bytes, URL-safe)."""
    return _urlsafe_token(_TOKEN_BYTES)


def new_user_code() -> str:
    """The short human-readable code shown on the podium screen (8 characters)."""
    return "".join(secrets.choice(_USER_CODE_ALPHABET) for _ in range(_USER_CODE_LENGTH))
