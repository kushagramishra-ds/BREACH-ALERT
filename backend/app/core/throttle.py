"""Failure counting and temporary lockouts, stored in the database (works with or without Redis).

Two interchangeable stores sit behind `Limiter`: Redis (default; one atomic Lua script per
hit, so concurrent requests cannot slip past a limit) and the database (explicit opt-in for
local use without Redis). If Redis is selected but unreachable the limiter fails closed (503).

Keys are built from keyed digests, so neither emails nor IP addresses are stored. Login keys
are per (account, IP) pair, so an attacker cannot lock the real owner out from their own
address; a much higher per-account ceiling with a short, non-escalating lock still stops
distributed guessing. A lockout doubles each time it is hit again within 24 h, up to `max_lock`. Callers check the lock
*before* verifying a secret, so a locked account gives the same answer for right and wrong
passwords, and unknown accounts are throttled exactly like real ones (no enumeration).
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import delete
from sqlalchemy.orm import Session

from backend.app.db.models import AuthThrottle


@dataclass(frozen=True)
class Policy:
    limit: int      # failures allowed inside the window
    window: int     # seconds
    base_lock: int  # first lockout, seconds
    max_lock: int   # cap, seconds


LOGIN_ACCOUNT = Policy(limit=5, window=900, base_lock=900, max_lock=86400)  # used per (account, IP) pair
LOGIN_ACCOUNT_ANY_IP = Policy(limit=30, window=3600, base_lock=300, max_lock=900)  # distributed guessing; short on purpose
LOGIN_IP = Policy(limit=20, window=900, base_lock=900, max_lock=3600)
RESET_REQUEST_ACCOUNT = Policy(limit=3, window=3600, base_lock=3600, max_lock=86400)  # per (account, IP) pair
MAIL_ACCOUNT = Policy(limit=6, window=3600, base_lock=3600, max_lock=3600)  # per account: mail is silently skipped, never a 429
REGISTER_IP = Policy(limit=10, window=3600, base_lock=3600, max_lock=86400)
RESET_REQUEST_IP = Policy(limit=10, window=3600, base_lock=3600, max_lock=86400)
RESET_CONFIRM_IP = Policy(limit=10, window=900, base_lock=900, max_lock=3600)
LOCKOUT_MEMORY = timedelta(hours=24)
BREAKER_SECONDS = 10.0   # a stopped Redis container costs 3-8 s per attempt (Docker DNS), so probe rarely


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def retry_after(db: Session, key: str, now: Optional[datetime] = None) -> int:
    """Seconds until the key is unlocked (0 if not locked)."""
    now = now or _now()
    row = db.get(AuthThrottle, key)
    if row is None or row.locked_until is None:
        return 0
    return max(0, int((_aware(row.locked_until) - now).total_seconds()) + 1) if _aware(row.locked_until) > now else 0


def record_failure(db: Session, key: str, policy: Policy, now: Optional[datetime] = None) -> None:
    now = now or _now()
    row = db.get(AuthThrottle, key)
    if row is None:
        row = AuthThrottle(key=key, failures=0, window_start=now, lockouts=0, updated_at=now)
        db.add(row)
    elif now - _aware(row.updated_at) > LOCKOUT_MEMORY:
        row.lockouts = 0
    if (now - _aware(row.window_start)).total_seconds() > policy.window:
        row.failures, row.window_start = 0, now
    row.failures += 1
    row.updated_at = now
    if row.failures >= policy.limit:
        row.lockouts += 1
        row.locked_until = now + timedelta(seconds=min(policy.max_lock, policy.base_lock * 2 ** (row.lockouts - 1)))
        row.failures, row.window_start = 0, now
    # Keep the table bounded: drop idle, unlocked rows older than two days.
    db.execute(delete(AuthThrottle).where(AuthThrottle.updated_at < now - timedelta(days=2),
                                          AuthThrottle.key != key))
    db.commit()


def reset(db: Session, key: str) -> None:
    db.execute(delete(AuthThrottle).where(AuthThrottle.key == key))
    db.commit()


# ------------------------------------------------------------------ Redis store
_LUA = """
local t = tonumber(ARGV[1]); if t < 0 then local r = redis.call('TIME'); t = tonumber(r[1]) + tonumber(r[2]) / 1e6 end
local limit, window, base, maxlock, memory = tonumber(ARGV[2]), tonumber(ARGV[3]), tonumber(ARGV[4]), tonumber(ARGV[5]), tonumber(ARGV[6])
local h = redis.call('HMGET', KEYS[1], 'f', 'ws', 'lo', 'lu', 'up')
local f, ws, lo, lu, up = tonumber(h[1]) or 0, tonumber(h[2]) or t, tonumber(h[3]) or 0, tonumber(h[4]) or 0, tonumber(h[5]) or t
if t - up > memory then lo = 0 end
if t - ws > window then f = 0; ws = t end
f = f + 1
if f >= limit then
  lo = lo + 1
  lu = t + math.min(maxlock, base * 2 ^ (lo - 1))
  f = 0; ws = t
end
redis.call('HSET', KEYS[1], 'f', f, 'ws', ws, 'lo', lo, 'lu', lu, 'up', t)
redis.call('EXPIRE', KEYS[1], math.ceil(memory + maxlock))
if lu > t then return math.ceil(lu - t) end
return 0
"""
PREFIX = "ba:auth:"
LOG_EVERY = 30.0  # seconds: an outage must be visible without one log line per blocked login

log = logging.getLogger("breachalert.throttle")
_h = {"failures": 0, "last_error": None, "last_error_at": None, "last_logged": 0.0, "lock": threading.Lock()}


def health() -> dict:
    """Process-local view of the Redis throttle store (for /ready and operators)."""
    with _h["lock"]:
        return {"status": "ok" if _h["failures"] == 0 else "unavailable", "consecutive_failures": _h["failures"],
                "last_error": _h["last_error"],
                "last_error_age_s": None if _h["last_error_at"] is None else int(time.time() - _h["last_error_at"])}


def _note_ok() -> None:
    with _h["lock"]:
        if _h["failures"]:
            log.warning("auth throttle store recovered after %d failed operation(s)", _h["failures"])
            _h["failures"] = 0


def _note_error(exc: Exception) -> None:
    now = time.time()
    with _h["lock"]:
        _h["failures"] += 1
        _h["last_error"], _h["last_error_at"] = type(exc).__name__, now
        if now - _h["last_logged"] >= LOG_EVERY:  # class only: the connection URL contains the Redis password
            _h["last_logged"] = now
            log.error("auth throttle store unavailable (%s, %d consecutive failures): failing closed, sign-in refused",
                      type(exc).__name__, _h["failures"])


class Limiter:
    """Failure counting + lockouts. `redis=None` selects the database store."""

    def __init__(self, db: Session, redis=None) -> None:
        self.db, self.r = db, redis
        if redis is not None:
            self._script = redis.register_script(_LUA)

    def _guard(self, fn):
        import redis as _redis
        from backend.app.core.errors import service_unavailable
        # Circuit breaker: right after a failure, refuse immediately instead of paying the (DNS/connect) timeout again
        # on every request. Still fail closed; it only makes the refusal fast. Retries resume after BREAKER_SECONDS.
        if time.time() < _h.get("open_until", 0.0) and _h.get("open_for") is self.r:
            with _h["lock"]:
                _h["failures"] += 1          # a refused sign-in still counts for /ready; no log line (already logged)
            raise service_unavailable("Sign-in is temporarily unavailable") from None
        try:
            out = fn()
        except _redis.RedisError as exc:  # fail closed: no throttle means no login. No fallback of any kind.
            _note_error(exc)
            _h["open_until"], _h["open_for"] = time.time() + BREAKER_SECONDS, self.r
            raise service_unavailable("Sign-in is temporarily unavailable") from None
        _note_ok()
        return out

    def locked_for(self, *keys: str, now: Optional[datetime] = None) -> int:
        if self.r is None:
            return max((retry_after(self.db, k, now) for k in keys), default=0)

        def go():
            sec, usec = self.r.time()
            t = now.timestamp() if now else sec + usec / 1e6
            vals = self.r.pipeline(transaction=False)
            for k in keys:
                vals.hget(PREFIX + k, "lu")
            return max((int(float(v) - t) + 1 for v in vals.execute() if v and float(v) > t), default=0)
        return self._guard(go)

    def fail(self, key: str, policy: Policy, now: Optional[datetime] = None) -> int:
        """Count one hit; returns the seconds the key is now locked for (0 if not locked)."""
        if self.r is None:
            record_failure(self.db, key, policy, now)
            return retry_after(self.db, key, now)
        t = now.timestamp() if now else -1
        return self._guard(lambda: int(self._script(keys=[PREFIX + key], args=[
            t, policy.limit, policy.window, policy.base_lock, policy.max_lock, int(LOCKOUT_MEMORY.total_seconds())])))

    def clear(self, key: str) -> None:
        if self.r is None:
            reset(self.db, key)
        else:
            self._guard(lambda: self.r.delete(PREFIX + key))
