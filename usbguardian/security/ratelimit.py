"""In-process rate limiting for authentication and costly endpoints.

This is deliberately simple and local to the process: USB Guardian is a
single-host dashboard, not a multi-tenant service. It protects against password
guessing and runaway scan requests, not against a distributed attack (there is
no shared state between processes). The documentation says so.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field


@dataclass
class _Bucket:
    attempts: list[float] = field(default_factory=list)
    blocked_until: float = 0.0


class RateLimiter:
    def __init__(self, *, max_attempts: int = 5, window_seconds: float = 300.0, lockout_seconds: float = 300.0):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.lockout_seconds = lockout_seconds
        self._buckets: dict[str, _Bucket] = {}
        self._lock = threading.Lock()

    def _now(self) -> float:
        return time.monotonic()

    def check(self, key: str) -> tuple[bool, float]:
        """Return (allowed, retry_after_seconds)."""

        now = self._now()
        with self._lock:
            bucket = self._buckets.setdefault(key, _Bucket())
            if bucket.blocked_until > now:
                return False, round(bucket.blocked_until - now, 1)
            bucket.attempts = [t for t in bucket.attempts if now - t < self.window_seconds]
            if len(bucket.attempts) >= self.max_attempts:
                bucket.blocked_until = now + self.lockout_seconds
                return False, self.lockout_seconds
            return True, 0.0

    def record_failure(self, key: str) -> None:
        now = self._now()
        with self._lock:
            bucket = self._buckets.setdefault(key, _Bucket())
            bucket.attempts.append(now)
            if len(bucket.attempts) >= self.max_attempts:
                bucket.blocked_until = now + self.lockout_seconds

    def reset(self, key: str) -> None:
        with self._lock:
            self._buckets.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()
