"""Fixed-window request rate limits (design doc §6).

Each scope has a fixed limit and window. A request is counted on arrival —
successful or not; unknown emails count under their normalized address so the
counter never reveals whether an account exists. The subject digest is
SHA-256 of ``scope + ":" + normalized subject``; rows live in the rate_limits
table (one row per subject holding the current window, cleaned up inside the
counting transaction). Once the window is exhausted, the next request gets
429 with a Retry-After of the remaining seconds.

Usage examples:
    limiter = RateLimiter(store)
    allowed, retry_after = await limiter.check("register_ip", peer_ip)
    if not allowed:
        return too_many_requests(retry_after)
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from conductor_service.ids import format_epoch, now_epoch
from conductor_service.security import sha256_digest
from conductor_service.store import Store


@dataclass(frozen=True)
class RateRule:
    """One scope's fixed window: request count and window length in seconds."""

    limit: int
    window_seconds: int


# The scopes and rules of design doc §6, fixed values.
RATE_RULES: dict[str, RateRule] = {
    "register_ip": RateRule(limit=5, window_seconds=3600),
    "login_email": RateRule(limit=10, window_seconds=900),
    "login_ip": RateRule(limit=60, window_seconds=900),
    "device_create_ip": RateRule(limit=5, window_seconds=600),
    "device_info_ip": RateRule(limit=20, window_seconds=600),
    "device_poll_code": RateRule(limit=1, window_seconds=3),
    "device_poll_ip": RateRule(limit=120, window_seconds=600),
    "device_approve_user": RateRule(limit=10, window_seconds=600),
    "reverse_token_pat": RateRule(limit=30, window_seconds=60),
    "client_token_pat": RateRule(limit=30, window_seconds=60),
}


def subject_digest(scope: str, subject: str) -> bytes:
    """The counter key: SHA-256 of scope + ':' + normalized subject (design doc §5)."""
    return sha256_digest(f"{scope}:{subject}")


class RateLimiter:
    """Checks and counts requests against the fixed windows."""

    def __init__(self, store: Store) -> None:
        self._store = store

    async def check(self, scope: str, subject: str) -> tuple[bool, int]:
        """Count one request for (scope, subject); returns (allowed, retry_after_seconds).

        The window start is aligned to the epoch so the fixed window is stable
        across processes and restarts. When the limit is exhausted the second
        value is the number of seconds until the window rolls over.
        """
        rule = RATE_RULES[scope]
        now = now_epoch()
        window_start = now - now % rule.window_seconds
        digest = subject_digest(scope, subject)
        allowed = await self._store.hit_rate_limit(
            scope, digest, format_epoch(window_start), rule.limit
        )
        if allowed:
            return True, 0
        return False, max(1, rule.window_seconds - (int(time.time()) % rule.window_seconds))
