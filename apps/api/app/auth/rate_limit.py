"""Sliding-window login rate limiter (5 attempts per 15 minutes)."""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

DEFAULT_MAX_LOGIN_ATTEMPTS = 5
DEFAULT_WINDOW_SECONDS = 15 * 60  # 15 minutes
DEFAULT_MAX_IP_ATTEMPTS = 25


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    allowed: bool
    remaining: int
    retry_after_seconds: int


class LoginRateLimiter:
    """Thread-safe sliding-window rate limiter enforcing 5 failed logins per 15 minutes."""

    def __init__(
        self,
        *,
        max_attempts: int = DEFAULT_MAX_LOGIN_ATTEMPTS,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
        max_ip_attempts: int = DEFAULT_MAX_IP_ATTEMPTS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.max_ip_attempts = max_ip_attempts
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._account_failures: dict[str, deque[float]] = {}
        self._pair_failures: dict[tuple[str, str], deque[float]] = {}
        self._ip_failures: dict[str, deque[float]] = {}

    def _prune(self, bucket: deque[float], now: float) -> None:
        cutoff = now - self.window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    @staticmethod
    def _normalize_email(email: str) -> str:
        return email.strip().lower()

    @staticmethod
    def _normalize_ip(client_ip: str) -> str:
        return (client_ip or "unknown").strip()

    def check(self, *, email: str, client_ip: str) -> RateLimitDecision:
        """Check whether an authentication attempt is permitted without recording a failure."""
        email_key = self._normalize_email(email)
        ip_key = self._normalize_ip(client_ip)
        now = self._clock()

        with self._lock:
            acct_q = self._account_failures.setdefault(email_key, deque())
            pair_q = self._pair_failures.setdefault((email_key, ip_key), deque())
            ip_q = self._ip_failures.setdefault(ip_key, deque())

            self._prune(acct_q, now)
            self._prune(pair_q, now)
            self._prune(ip_q, now)

            if (
                len(acct_q) >= self.max_attempts
                or len(pair_q) >= self.max_attempts
                or len(ip_q) >= self.max_ip_attempts
            ):
                oldest_candidates = []
                if len(acct_q) >= self.max_attempts and acct_q:
                    oldest_candidates.append(acct_q[0])
                if len(pair_q) >= self.max_attempts and pair_q:
                    oldest_candidates.append(pair_q[0])
                if len(ip_q) >= self.max_ip_attempts and ip_q:
                    oldest_candidates.append(ip_q[0])
                oldest = min(oldest_candidates) if oldest_candidates else now
                retry_after = max(1, int((oldest + self.window_seconds) - now) + 1)
                return RateLimitDecision(
                    allowed=False,
                    remaining=0,
                    retry_after_seconds=retry_after,
                )

            remaining = max(0, self.max_attempts - max(len(acct_q), len(pair_q)))
            return RateLimitDecision(
                allowed=True,
                remaining=remaining,
                retry_after_seconds=0,
            )

    def record_failure(self, *, email: str, client_ip: str) -> RateLimitDecision:
        """Record a failed login or MFA attempt and return updated rate-limit status."""
        email_key = self._normalize_email(email)
        ip_key = self._normalize_ip(client_ip)
        now = self._clock()

        with self._lock:
            acct_q = self._account_failures.setdefault(email_key, deque())
            pair_q = self._pair_failures.setdefault((email_key, ip_key), deque())
            ip_q = self._ip_failures.setdefault(ip_key, deque())

            self._prune(acct_q, now)
            self._prune(pair_q, now)
            self._prune(ip_q, now)

            acct_q.append(now)
            pair_q.append(now)
            ip_q.append(now)

            remaining = max(0, self.max_attempts - max(len(acct_q), len(pair_q)))
            allowed = (
                len(acct_q) < self.max_attempts
                and len(pair_q) < self.max_attempts
                and len(ip_q) < self.max_ip_attempts
            )
            retry_after = 0
            if not allowed:
                retry_after = max(1, int((acct_q[0] + self.window_seconds) - now) + 1)
            return RateLimitDecision(
                allowed=allowed,
                remaining=remaining,
                retry_after_seconds=retry_after,
            )

    def reset(self, *, email: str, client_ip: str) -> None:
        """Clear account and pair counters after successful authentication."""
        email_key = self._normalize_email(email)
        ip_key = self._normalize_ip(client_ip)
        with self._lock:
            self._account_failures.pop(email_key, None)
            self._pair_failures.pop((email_key, ip_key), None)
