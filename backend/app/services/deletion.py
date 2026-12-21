"""Transactional deletion service (Milestone 4).

Ensures watch deletion cascades to:
- WatchedEmail (watch)
- VerificationToken
- Exposure
- Scan
- Notification

All via DB cascade + explicit cleanup. Idempotent.
"""

from __future__ import annotations

from sqlalchemy import delete
from sqlalchemy.orm import Session

from backend.app.services import audit

from backend.app.db.models import (
    WatchedEmail,
    VerificationToken,
    Exposure,
    Scan,
    Notification,
    NotificationDelivery,
    AuthSession,
    PasswordResetToken,
    EmailVerificationToken,
    User,
    Subscription,
    CheckoutSession,
)


def delete_watch(db: Session, watch_id: str, user_id: str | None = None) -> bool:
    """Delete a single watch and all associated data. Returns True if deleted."""
    query = db.query(WatchedEmail).filter(WatchedEmail.id == watch_id)
    if user_id:
        query = query.filter(WatchedEmail.user_id == user_id)
    watch = query.first()
    if not watch:
        return False

    # Delete associated data explicitly (cascade handles some but explicit is clearer)
    db.execute(delete(Exposure).where(Exposure.watch_id == watch_id))
    db.execute(delete(Scan).where(Scan.watch_id == watch_id))
    db.execute(delete(Notification).where(Notification.watch_id == watch_id))
    db.execute(delete(VerificationToken).where(VerificationToken.watch_id == watch_id))

    db.delete(watch)
    db.commit()
    return True


def delete_account(db: Session, user_id: str) -> bool:
    """Delete a user account and all associated data. Returns True if deleted."""
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return False

    # Explicit cascade to avoid any FK issues
    db.execute(delete(Exposure).where(Exposure.watch_id.in_(
        db.query(WatchedEmail.id).filter(WatchedEmail.user_id == user_id)
    )))
    db.execute(delete(Scan).where(Scan.watch_id.in_(
        db.query(WatchedEmail.id).filter(WatchedEmail.user_id == user_id)
    )))
    db.execute(delete(NotificationDelivery).where(NotificationDelivery.notification_id.in_(
        db.query(Notification.id).filter(Notification.watch_id.in_(
            db.query(WatchedEmail.id).filter(WatchedEmail.user_id == user_id)))
    )))
    db.execute(delete(AuthSession).where(AuthSession.user_id == user_id))
    db.execute(delete(Subscription).where(Subscription.user_id == user_id))
    db.execute(delete(CheckoutSession).where(CheckoutSession.user_id == user_id))
    db.execute(delete(PasswordResetToken).where(PasswordResetToken.user_id == user_id))
    db.execute(delete(EmailVerificationToken).where(EmailVerificationToken.user_id == user_id))
    audit.anonymise_user(db, user_id)
    db.execute(delete(Notification).where(Notification.watch_id.in_(
        db.query(WatchedEmail.id).filter(WatchedEmail.user_id == user_id)
    )))
    db.execute(delete(VerificationToken).where(VerificationToken.user_id == user_id))
    db.execute(delete(WatchedEmail).where(WatchedEmail.user_id == user_id))

    db.delete(user)
    db.commit()
    return True


def purge_user_data(db: Session, user_id: str) -> dict[str, int]:
    """Purge all user data without deleting the account (GDPR-style). Returns counts."""
    watches = db.query(WatchedEmail).filter(WatchedEmail.user_id == user_id).all()
    watch_ids = [w.id for w in watches]

    counts = {"exposures": 0, "scans": 0, "notifications": 0, "verification_tokens": 0, "watches": len(watch_ids)}

    if watch_ids:
        from sqlalchemy import delete
        counts["exposures"] = db.execute(delete(Exposure).where(Exposure.watch_id.in_(watch_ids))).rowcount
        counts["scans"] = db.execute(delete(Scan).where(Scan.watch_id.in_(watch_ids))).rowcount
        counts["notifications"] = db.execute(delete(Notification).where(Notification.watch_id.in_(watch_ids))).rowcount

    counts["verification_tokens"] = db.execute(
        delete(VerificationToken).where(VerificationToken.user_id == user_id)
    ).rowcount

    db.commit()
    return counts
