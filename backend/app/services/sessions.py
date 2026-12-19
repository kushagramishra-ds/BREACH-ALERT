"""Server-side sessions. The cookie holds a random token; the database holds only its keyed digest.

Logout and revocation take effect immediately, including for copied cookies, because every
request is validated against the database. Sessions end at the absolute lifetime or after an
idle period, whichever comes first.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import update
from sqlalchemy.orm import Session

from backend.app.core.config import get_settings
from backend.app.core.security import keyed_digest
from backend.app.db.models import AuthSession

TOUCH_EVERY = timedelta(seconds=60)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _digest(token: str) -> str:
    return keyed_digest("session", token)


def create_session(db: Session, user_id: str, now: Optional[datetime] = None) -> str:
    """Always issues a fresh token (no session fixation). Returns the cookie value."""
    now = now or _now()
    token = secrets.token_urlsafe(32)
    db.add(AuthSession(id=_digest(token), user_id=user_id, created_at=now, last_seen_at=now,
                       expires_at=now + timedelta(seconds=get_settings().session_ttl_seconds)))
    db.commit()
    return token


def validate(db: Session, token: Optional[str], now: Optional[datetime] = None) -> Optional[AuthSession]:
    if not token or len(token) > 200:
        return None
    now = now or _now()
    s = db.get(AuthSession, _digest(token))
    if s is None or s.revoked_at is not None or _aware(s.expires_at) <= now:
        return None
    if now - _aware(s.last_seen_at) > timedelta(seconds=get_settings().session_idle_seconds):
        return None
    if now - _aware(s.last_seen_at) > TOUCH_EVERY:
        s.last_seen_at = now
        db.commit()
    return s


def revoke(db: Session, session_id: str, now: Optional[datetime] = None) -> None:
    db.execute(update(AuthSession).where(AuthSession.id == session_id, AuthSession.revoked_at.is_(None))
               .values(revoked_at=now or _now()))
    db.commit()


def revoke_all(db: Session, user_id: str, except_id: Optional[str] = None, now: Optional[datetime] = None) -> None:
    q = update(AuthSession).where(AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None))
    if except_id:
        q = q.where(AuthSession.id != except_id)
    db.execute(q.values(revoked_at=now or _now()))
    db.commit()
