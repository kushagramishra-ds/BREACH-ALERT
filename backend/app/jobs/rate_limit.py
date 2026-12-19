"""Provider rate limiting in Redis: sliding window plus a provider-wide pause.

Shared by every worker process, so the limit holds across restarts and scale-out.
"""

from __future__ import annotations

import time
import uuid

import redis

WINDOW_SECONDS = 60.0


class ProviderRateLimiter:
    def __init__(self, client, provider: str, rpm: int) -> None:
        self._r = client
        self._rpm = rpm
        self._win_key = f"ba:rl:{provider}:window"
        self._pause_key = f"ba:rl:{provider}:pause_until"

    def paused_for(self, now: float | None = None) -> float:
        now = time.time() if now is None else now
        raw = self._r.get(self._pause_key)
        return max(0.0, float(raw) - now) if raw else 0.0

    def pause(self, seconds: float, now: float | None = None) -> None:
        """Pause all lookups (e.g. after 429 Retry-After). Only ever extends the pause."""
        now = time.time() if now is None else now
        until = now + seconds
        cur = self._r.get(self._pause_key)
        if cur is None or float(cur) < until:
            self._r.set(self._pause_key, until, ex=int(seconds) + 60)

    def try_acquire(self, now: float | None = None) -> tuple[bool, float]:
        """Take one slot. Returns (allowed, seconds_to_wait_if_denied)."""
        now = time.time() if now is None else now
        wait = self.paused_for(now)
        if wait > 0:
            return False, wait
        with self._r.pipeline() as pipe:
            for _ in range(10):  # optimistic-lock retries
                try:
                    pipe.watch(self._win_key)
                    pipe.zremrangebyscore(self._win_key, 0, now - WINDOW_SECONDS)  # immediate: trims before count
                    used = pipe.zcard(self._win_key)
                    if used < self._rpm:
                        pipe.multi()
                        pipe.zadd(self._win_key, {f"{now}:{uuid.uuid4().hex[:8]}": now})
                        pipe.expire(self._win_key, int(WINDOW_SECONDS) + 5)
                        pipe.execute()
                        return True, 0.0
                    oldest = pipe.zrange(self._win_key, 0, 0, withscores=True)
                    pipe.unwatch()
                    return False, max(0.1, oldest[0][1] + WINDOW_SECONDS - now) if oldest else 1.0
                except redis.WatchError:
                    continue
        return False, 1.0
