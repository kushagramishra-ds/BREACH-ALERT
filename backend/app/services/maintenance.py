"""Periodic housekeeping: audit retention and removal of dead security rows.

Everything here only deletes data that no longer has any effect (expired or revoked sessions, spent or expired
one-time tokens, idle throttle rows) or that is past its retention period (audit events). Safe to run repeatedly and
from several workers at once.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import and_, delete, or_, update
from sqlalchemy.orm import Session

from backend.app.core.config import get_settings
from backend.app.db.models import AuthSession, AuthThrottle, EmailVerificationToken, PasswordResetToken, User
from backend.app.services import audit

log = logging.getLogger("breachalert.maintenance")
GRACE = timedelta(days=1)         # keep dead sessions/tokens a day: useful when investigating a report
TOKEN_KEEP = timedelta(days=7)


def run_maintenance(db: Session, now: Optional[datetime] = None) -> dict[str, int]:
    now = now or datetime.now(timezone.utc)
    out = {"audit_events": audit.purge_older_than(db, get_settings().audit_retention_days, now=now)}
    out["sessions"] = db.execute(delete(AuthSession).where(
        or_(AuthSession.expires_at < now - GRACE, and_(AuthSession.revoked_at.is_not(None), AuthSession.revoked_at < now - GRACE)))).rowcount
    for model, key in ((PasswordResetToken, "reset_tokens"), (EmailVerificationToken, "verification_tokens")):
        out[key] = db.execute(delete(model).where(or_(model.expires_at < now - TOKEN_KEEP,
                                                      and_(model.used_at.is_not(None), model.used_at < now - TOKEN_KEEP)))).rowcount
    out["throttle_rows"] = db.execute(delete(AuthThrottle).where(AuthThrottle.updated_at < now - timedelta(days=2))).rowcount
    out["phone_codes"] = db.execute(update(User).where(User.phone_code_expires_at.is_not(None), User.phone_code_expires_at < now - GRACE)
                                    .values(phone_code_digest=None, phone_code_expires_at=None, phone_code_attempts=0)).rowcount
    db.commit()
    return out


def make_maintenance(settings, redis_client):
    """Callable for the worker loop. A Redis lock makes it run once per interval across all workers."""
    from backend.app.db.session import get_session_factory

    interval = settings.audit_cleanup_interval_seconds
    lock_key = "ba:maintenance:lock"

    def run() -> Optional[dict]:
        if not redis_client.set(lock_key, "1", nx=True, ex=interval):
            return None  # another worker (or an earlier tick) already did it this interval
        db = None
        try:
            db = get_session_factory()()
            counts = run_maintenance(db)
        except Exception as exc:  # noqa: BLE001
            if db is not None:
                db.rollback()
            redis_client.delete(lock_key)  # let the next tick retry instead of waiting a whole interval
            log.error("maintenance failed (%s)", type(exc).__name__)
            return None
        finally:
            if db is not None:
                db.close()
        log.info("maintenance done: %s", ", ".join(f"{k}={v}" for k, v in counts.items()))
        return counts
    return run
