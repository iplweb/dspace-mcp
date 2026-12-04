# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""Rate limiting of the fallback login form (e-mail + password checked by DSpace).

Failed attempts are counted per client address and per e-mail address in a sliding
window. When a key reaches its limit it is locked out; each further lockout of the
same key (before it has been quiet for a whole window) doubles the lockout time, up
to a maximum. While locked out, attempts are refused without asking DSpace and do
not count. A successful login clears the e-mail's record (not the address's: one
valid account must not reset the counter for guessing others).

The state is kept in memory: it is per process and starts empty after a restart,
which is enough to make password guessing through this form slow. The client
address is what uvicorn reports, i.e. X-Forwarded-For from a trusted proxy
(MCP_FORWARDED_ALLOW_IPS); see the README for proxy configuration.
"""

import math
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field

# Forget keys that have been quiet this long beyond their window (bounded memory).
PRUNE_EVERY = 1000


@dataclass
class _State:
    failures: deque[float] = field(default_factory=deque)
    locked_until: float = 0.0
    lockouts: int = 0


class LoginRateLimiter:
    def __init__(
        self,
        max_failures_ip: int,
        max_failures_email: int,
        window: int,
        lockout: int,
        lockout_max: int,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.limits = {"ip": max_failures_ip, "email": max_failures_email}
        self.window = window
        self.lockout = lockout
        self.lockout_max = max(lockout_max, lockout)
        self.clock = clock
        self._state: dict[tuple[str, str], _State] = {}
        self._ops = 0

    @staticmethod
    def _keys(ip: str | None, email: str | None) -> list[tuple[str, str]]:
        keys = []
        if ip:
            keys.append(("ip", ip))
        email = (email or "").strip().lower()
        if email:
            keys.append(("email", email))
        return keys

    def _enabled(self, kind: str) -> bool:
        return self.limits[kind] > 0

    def retry_after(self, ip: str | None, email: str | None) -> int:
        """Seconds until an attempt is allowed again (0: allowed now)."""
        now = self.clock()
        wait = 0.0
        for key in self._keys(ip, email):
            state = self._state.get(key)
            if state and self._enabled(key[0]) and state.locked_until > now:
                wait = max(wait, state.locked_until - now)
        return math.ceil(wait)

    def failure(self, ip: str | None, email: str | None) -> None:
        now = self.clock()
        for key in self._keys(ip, email):
            if not self._enabled(key[0]):
                continue
            state = self._state.setdefault(key, _State())
            if state.locked_until > now:
                continue
            failures = state.failures
            failures.append(now)
            while failures and failures[0] <= now - self.window:
                failures.popleft()
            if len(failures) >= self.limits[key[0]]:
                if state.locked_until and now - state.locked_until > self.window:
                    state.lockouts = 0  # quiet for a whole window since the last lockout
                state.lockouts += 1
                duration = min(self.lockout * 2 ** (state.lockouts - 1), self.lockout_max)
                state.locked_until = now + duration
                failures.clear()
        self._maybe_prune(now)

    def success(self, email: str | None) -> None:
        for key in self._keys(None, email):
            self._state.pop(key, None)

    def _maybe_prune(self, now: float) -> None:
        self._ops += 1
        if self._ops % PRUNE_EVERY:
            return
        horizon = now - self.window - self.lockout_max
        for key in [k for k, s in self._state.items()
                    if s.locked_until < horizon and (not s.failures or s.failures[-1] < horizon)]:
            del self._state[key]


def parse_rate(value: str | None, default: tuple[int, int]) -> tuple[int, int]:
    """"N/SECONDS" (e.g. "60/3600") -> (N, SECONDS); "0" or "off" disables (0, 1)."""
    value = (value or "").strip().lower()
    if not value:
        return default
    if value in ("0", "off", "false", "no"):
        return 0, 1
    count, sep, seconds = value.partition("/")
    try:
        n, s = int(count), int(seconds) if sep else 60
    except ValueError:
        raise ValueError(f"bad rate {value!r}: expected N/SECONDS, e.g. 60/3600") from None
    if n < 0 or s <= 0:
        raise ValueError(f"bad rate {value!r}: expected N/SECONDS, e.g. 60/3600")
    return n, s


class RequestRateLimiter:
    """At most `limit` requests per key (client address) in a sliding window of `window` seconds."""

    def __init__(self, limit: int, window: int, clock: Callable[[], float] = time.monotonic):
        self.limit = limit
        self.window = window
        self.clock = clock
        self._hits: dict[str, deque[float]] = {}
        self._ops = 0

    def hit(self, key: str | None) -> int:
        """Count a request; 0 if allowed, else seconds until the next one is (not counted)."""
        if self.limit <= 0 or not key:
            return 0
        now = self.clock()
        hits = self._hits.setdefault(key, deque())
        while hits and hits[0] <= now - self.window:
            hits.popleft()
        self._maybe_prune(now)
        if len(hits) >= self.limit:
            return max(1, math.ceil(hits[0] + self.window - now))
        hits.append(now)
        return 0

    def _maybe_prune(self, now: float) -> None:
        self._ops += 1
        if self._ops % PRUNE_EVERY:
            return
        for key in [k for k, h in self._hits.items() if not h or h[-1] <= now - self.window]:
            del self._hits[key]
