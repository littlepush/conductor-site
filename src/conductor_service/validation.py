"""Write-entry validation rules, one implementation shared by every caller.

Per the repo rule, validation happens only where data is written (the account
APIs are the write entries for accounts and device authorizations). Reads and
internal callers consume already validated data and never re-check rules here.
The HTTP handlers call these helpers to produce 400 responses; the store
enforces only what the schema itself guarantees (UNIQUE / FK / CHECK).

Usage examples:
    is_valid_email("user@example.com")        # True
    is_valid_password("short")                # False (needs 12-128 characters)
    is_valid_device_name("Study MacBook")     # True (1-80 characters)
"""

from __future__ import annotations

import re

# Pragmatic address shape: one "@", non-empty local part and domain, and a
# dotted domain. Deliberately not RFC-complete; the goal is rejecting obvious
# garbage without blocking legitimate addresses.
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

MAX_EMAIL_LENGTH = 254
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128
MIN_NAME_LENGTH = 1
MAX_NAME_LENGTH = 80


def is_valid_email(email: str) -> bool:
    """The address shape for accounts (design doc §5: checked at the write entry)."""
    if not isinstance(email, str) or not email or len(email) > MAX_EMAIL_LENGTH:
        return False
    return _EMAIL_RE.match(email) is not None


def is_valid_password(password: str) -> bool:
    """Account password length: 12-128 characters (design doc §5)."""
    return isinstance(password, str) and MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH


def is_valid_name(name: str) -> bool:
    """Display name length for devices and services: 1-80 characters (design doc §5)."""
    return isinstance(name, str) and MIN_NAME_LENGTH <= len(name) <= MAX_NAME_LENGTH
