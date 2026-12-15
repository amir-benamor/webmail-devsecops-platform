"""Sliding-window brute-force protection for the sign-in endpoint."""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field


@dataclass
class _FailureWindow:
    failures: list[float] = field(default_factory=list)
    locked_until: float = 0.0


class LoginRateLimiter:
    """Thread-safe limiter keyed by client IP and normalized email.

    State is local to the process, which matches the single-replica Compose
    deployment. Horizontal scaling would swap this for a shared Redis store.
    """

    def __init__(
        self,
        max_attempts: int = 10,
        window_seconds: int = 300,
        lockout_seconds: int = 300,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_attempts = max(1, int(max_attempts))
        self.window_seconds = max(1, int(window_seconds))
        self.lockout_seconds = max(1, int(lockout_seconds))
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: dict[tuple[str, str], _FailureWindow] = {}

    def _prune(self, entry: _FailureWindow, now: float) -> None:
        cutoff = now - self.window_seconds
        entry.failures = [ts for ts in entry.failures if ts > cutoff]

    def _prune_stale_entries(self, now: float) -> None:
        if len(self._entries) < 2048:
            return
        stale: list[tuple[str, str]] = []
        for key, entry in self._entries.items():
            self._prune(entry, now)
            if not entry.failures and entry.locked_until <= now:
                stale.append(key)
        for key in stale:
            del self._entries[key]

    def retry_after(self, key: tuple[str, str]) -> int:
        """Return remaining lockout seconds for ``key``, or 0 when allowed."""
        now = self._clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return 0
            if entry.locked_until > now:
                return max(1, math.ceil(entry.locked_until - now))
            if entry.locked_until:
                # Lockout expired: start with a clean window.
                entry.locked_until = 0.0
                entry.failures.clear()
            return 0

    def record_failure(self, key: tuple[str, str]) -> None:
        """Record a failed attempt and engage the lockout at the threshold."""
        now = self._clock()
        with self._lock:
            self._prune_stale_entries(now)
            entry = self._entries.setdefault(key, _FailureWindow())
            self._prune(entry, now)
            entry.failures.append(now)
            if len(entry.failures) >= self.max_attempts:
                entry.locked_until = now + self.lockout_seconds
                entry.failures.clear()

    def reset(self, key: tuple[str, str]) -> None:
        """Clear failure history after a successful sign-in."""
        with self._lock:
            self._entries.pop(key, None)
