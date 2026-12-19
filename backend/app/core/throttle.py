"""Failure counting and temporary lockouts, stored in the database (works with or without Redis).

Keys are built from keyed digests, so neither emails nor IP addresses are stored. A lockout
doubles each time it is hit again within 24 h, up to `max_lock`. Callers check the lock
*before* verifying a secret, so a locked account gives the same answer for right and wrong
passwords, and unknown accounts are throttled exactly like real ones (no enumeration).
"""

from __future__ import annotations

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


LOGIN_ACCOUNT = Policy(limit=5, window=900, base_lock=900, max_lock=86400)
LOGIN_IP = Policy(limit=20, window=900, base_lock=900, max_lock=3600)
RESET_REQUEST_ACCOUNT = Policy(limit=3, window=3600, base_lock=3600, max_lock=86400)
RESET_REQUEST_IP = Policy(limit=10, window=3600, base_lock=3600, max_lock=86400)
RESET_CONFIRM_IP = Policy(limit=10, window=900, base_lock=900, max_lock=3600)
LOCKOUT_MEMORY = timedelta(hours=24)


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
