"""Time, id and normalization helpers shared by the store and the API layer.

All persisted timestamps use one fixed UTC shape, ``YYYY-MM-DDTHH:MM:SS.sssZ``
(three millisecond digits and a ``Z`` suffix, never ``+00:00``), so plain
string comparison in SQL equals chronological comparison. Resource ids are
UUID text values (design doc §5).

Usage examples:
    ts = now_ts()             # "2026-11-23T08:30:12.345Z"
    ts = format_epoch(now_epoch() + 7 * 86400)
    user_id = new_uuid()      # "5f0c..."
    email = normalize_email("  User@Example.COM ")  # "user@example.com"
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

SECONDS_PER_DAY = 86400


def now_epoch() -> int:
    """The current moment as whole UTC seconds (rate-limit window math)."""
    return int(datetime.now(UTC).timestamp())


def format_epoch(epoch: int) -> str:
    """Render whole UTC seconds in the fixed storage format (milliseconds .000)."""
    return (
        datetime.fromtimestamp(epoch, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    )


def now_ts() -> str:
    """The current moment in the fixed storage format (millisecond precision)."""
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def new_uuid() -> str:
    """A random UUID text value (users, devices, services and sessions ids)."""
    return str(uuid.uuid4())


def normalize_email(email: str) -> str:
    """The account identifier: surrounding whitespace removed, lowercased (design doc §5)."""
    return email.strip().lower()
