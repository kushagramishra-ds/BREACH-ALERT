"""Transactional outbox: create one logical alert per (watch, breach) and deliver it.

- create_alert() runs inside the caller's transaction (same commit as the exposure), so an
  exposure and its alert exist together or not at all.
- Notification is unique per (watch_id, breach_name); deliveries are per channel. Retries
  only update delivery rows, so they can never create a second logical alert.
- dispatch_due() is safe with several workers: a delivery is claimed by a compare-and-set
  on next_attempt_at. A crash after sending but before commit re-sends once the claim
  expires (at-least-once); the idempotency key is passed to the provider.
"""

from __future__ import annotations

import logging
import secrets
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from backend.app.core.config import get_settings
from backend.app.core.security import decrypt_email
from backend.app.db.models import (
    Breach, Notification, NotificationChannel, NotificationDelivery, NotificationStatus, Plan, User, WatchedEmail,
)
from backend.app.notifications.base import Message, SendResult, Sender
from backend.app.notifications.templates import render_email, render_sms
from backend.app.services.recommendations import recommend

log = logging.getLogger("breachalert.notify")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def create_alert(db: Session, watch: WatchedEmail, breach_name: str, now: Optional[datetime] = None) -> Optional[Notification]:
    """Add the logical alert + per-channel deliveries to the session (caller commits).
    Returns None if this (watch, breach) already has an alert."""
    now = now or _now()
    key = f"{watch.id}:{breach_name}"
    if db.scalar(select(Notification.id).where(Notification.idempotency_key == key)):
        return None
    n = Notification(
        id=f"ntf_{secrets.token_hex(12)}", watch_id=watch.id, breach_name=breach_name,
        channel=NotificationChannel.EMAIL, idempotency_key=key, status=NotificationStatus.PENDING, created_at=now,
    )
    db.add(n)
    channels = [NotificationChannel.EMAIL]
    user = db.get(User, watch.user_id)
    if user and user.plan == Plan.FAMILY and user.phone_encrypted and user.phone_verified_at:  # SMS: Family plan only
        channels.append(NotificationChannel.SMS)
    for ch in channels:
        db.add(NotificationDelivery(
            id=f"dlv_{secrets.token_hex(12)}", notification=n, channel=ch, next_attempt_at=now, created_at=now,
        ))
    return n


def backoff_seconds(attempts: int, base: int, cap: int) -> int:
    return min(cap, base * 2 ** max(0, attempts - 1))


def _aware(d: datetime) -> datetime:
    """SQLite returns naive datetimes; treat them as UTC so comparisons never mix kinds."""
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _aggregate(n: Notification) -> None:
    ds = n.deliveries
    n.attempts = sum(d.attempts for d in ds)
    if any(d.status == NotificationStatus.PENDING for d in ds):
        n.status = NotificationStatus.PENDING
    elif any(d.status == NotificationStatus.DELIVERED for d in ds):
        n.status = NotificationStatus.DELIVERED
        n.delivered_at = min(_aware(d.delivered_at) for d in ds if d.delivered_at)
    else:
        n.status = NotificationStatus.FAILED
    errs = [d.last_error for d in ds if d.last_error]
    n.last_error = errs[-1] if errs else None


def _build_message(db: Session, d: NotificationDelivery) -> Optional[Message]:
    n = d.notification
    watch = db.get(WatchedEmail, n.watch_id)
    user = db.get(User, watch.user_id) if watch else None
    if not watch or not user:
        return None
    breach = db.scalar(select(Breach).where(Breach.name == n.breach_name))
    classes = list(breach.data_classes) if breach else []
    provider = breach.provider if breach else "unknown"
    simulated = provider == "mock"
    watched = decrypt_email(watch.email_encrypted)
    key = f"{n.idempotency_key}:{d.channel.value}"
    if d.channel == NotificationChannel.EMAIL:
        subject, body = render_email(n.breach_name, watched, classes, recommend(classes), provider=provider, simulated=simulated)
        return Message("email", decrypt_email(user.email_encrypted), body, key, subject)
    if not user.phone_encrypted or not user.phone_verified_at or user.plan != Plan.FAMILY:
        return None
    return Message("sms", decrypt_email(user.phone_encrypted), render_sms(n.breach_name, watched, simulated=simulated), key)


def _sms_over_cap(db: Session, d: NotificationDelivery, now: datetime) -> bool:
    """Per-account rolling 24 h cap on alert texts. Email is unaffected, so the alert still arrives."""
    if d.channel != NotificationChannel.SMS:
        return False
    uid = db.scalar(select(WatchedEmail.user_id).join(Notification, Notification.watch_id == WatchedEmail.id)
                    .where(Notification.id == d.notification_id))
    sent = db.scalar(select(func.count()).select_from(NotificationDelivery)
                     .join(Notification, Notification.id == NotificationDelivery.notification_id)
                     .join(WatchedEmail, WatchedEmail.id == Notification.watch_id)
                     .where(WatchedEmail.user_id == uid, NotificationDelivery.channel == NotificationChannel.SMS,
                            NotificationDelivery.status == NotificationStatus.DELIVERED,
                            NotificationDelivery.delivered_at > now - timedelta(hours=24)))
    return (sent or 0) >= get_settings().sms_alerts_per_day


def dispatch_due(
    db: Session, senders: dict[str, Sender], now: Optional[datetime] = None, *,
    max_attempts: int = 5, backoff_base: int = 60, backoff_max: int = 3600, claim_seconds: int = 120, limit: int = 20,
) -> dict[str, int]:
    now = now or _now()
    counts = {"delivered": 0, "retry": 0, "failed": 0, "skipped_claimed": 0}
    due = db.execute(
        select(NotificationDelivery.id, NotificationDelivery.next_attempt_at)
        .where(NotificationDelivery.status == NotificationStatus.PENDING, NotificationDelivery.next_attempt_at <= now)
        .order_by(NotificationDelivery.next_attempt_at).limit(limit)
    ).all()
    for did, seen_at in due:
        claimed = db.execute(
            update(NotificationDelivery)
            .where(NotificationDelivery.id == did, NotificationDelivery.status == NotificationStatus.PENDING,
                   NotificationDelivery.next_attempt_at == seen_at)
            .values(next_attempt_at=now + timedelta(seconds=claim_seconds))
        ).rowcount
        db.commit()
        if claimed != 1:
            counts["skipped_claimed"] += 1
            continue
        d = db.get(NotificationDelivery, did)
        db.refresh(d)
        if _sms_over_cap(db, d, now):
            d.next_attempt_at = now + timedelta(hours=1)  # not an attempt: retried when the 24 h window has room
            db.commit()
            counts["deferred_sms_cap"] = counts.get("deferred_sms_cap", 0) + 1
            continue
        try:
            msg = _build_message(db, d)
            result = SendResult(False, False, "destination unavailable") if msg is None else senders[msg.channel].send(msg)
        except Exception as exc:  # decrypt/render/sender bug: retry, record class name only
            result = SendResult(False, True, f"sender error: {type(exc).__name__}")
        d.attempts += 1
        if result.ok:
            d.status, d.delivered_at, d.last_error = NotificationStatus.DELIVERED, now, None
            counts["delivered"] += 1
        elif result.retryable and d.attempts < max_attempts:
            d.last_error = result.error
            d.next_attempt_at = now + timedelta(seconds=backoff_seconds(d.attempts, backoff_base, backoff_max))
            counts["retry"] += 1
        else:
            d.status = NotificationStatus.FAILED
            d.last_error = result.error if not result.retryable else f"max attempts exceeded: {result.error}"
            counts["failed"] += 1
            log.error("delivery failed id=%s channel=%s reason=%s", d.id, d.channel.value, d.last_error)
        _aggregate(d.notification)
        db.commit()
    return counts
