"""Security audit trail. Stores event codes plus keyed digests of the account and client address
(never emails, IPs, tokens or passwords). Writing is best-effort: an audit failure must not turn
a successful sign-in into an error, but it is logged (exception class only)."""

from __future__ import annotations

import logging
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import delete, update
from sqlalchemy.orm import Session

from backend.app.core.security import keyed_digest
from backend.app.db.models import AuditEvent

log = logging.getLogger("breachalert.audit")

EVENTS = {
    "register_requested", "register_existing_account", "email_verified", "email_verify_failed",
    "login", "login_unverified", "logout", "logout_all", "password_changed",
    "reset_requested", "reset_completed", "reset_failed", "lockout", "rate_limited", "account_deleted",
    "phone_code_sent", "phone_verified", "phone_verify_failed", "phone_removed",
    "checkout_started", "plan_upgraded", "plan_downgraded", "billing_webhook_rejected", "billing_duplicate_payment",
}


def record(db: Session, event: str, outcome: str, *, ip: Optional[str] = None, email: Optional[str] = None,
           user_id: Optional[str] = None, detail: Optional[str] = None, now: Optional[datetime] = None) -> None:
    assert event in EVENTS, event  # fixed vocabulary: no free text can carry sensitive data
    try:
        db.add(AuditEvent(
            id=secrets.token_hex(16), at=now or datetime.now(timezone.utc), event=event, outcome=outcome,
            user_id=user_id, acct_digest=keyed_digest("acct", email.strip().lower()) if email else None,
            ip_digest=keyed_digest("ip", ip) if ip else None, detail=detail))
        db.commit()
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        log.error("audit write failed: %s", type(exc).__name__)


def anonymise_user(db: Session, user_id: str) -> None:
    """Account deletion: keep the event trail but drop the link to the person."""
    db.execute(update(AuditEvent).where(AuditEvent.user_id == user_id).values(user_id=None, acct_digest=None))


def purge_older_than(db: Session, days: int, now: Optional[datetime] = None) -> int:
    n = db.execute(delete(AuditEvent).where(AuditEvent.at < (now or datetime.now(timezone.utc)) - timedelta(days=days))).rowcount
    db.commit()
    return n
