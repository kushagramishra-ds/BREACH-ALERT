"""Core domain models for BreachAlert (Milestone 4).

Entities (per CONTRACT.md + IMPLEMENTATION_PLAN.md):
- User: account identity, authentication hash, created_at
- WatchedEmail: opaque ID, user_id, encrypted email, keyed lookup digest,
  nullable verified_at, timestamps and status
- VerificationToken: hashed token, watch association, expiry, used timestamp,
  attempt/resend controls
- Breach: normalized provider ID/name, breach_date, added_date, data classes
- Exposure: watch association, breach association/name, first_seen_at,
  unique (watch_id, breach_name) constraint
- Scan: audit trail
- Notification: (watch_id, breach_name) unique, channel, idempotency, outbox state

Contract invariants enforced here:
- watch {id, user_id, email, verified_at}
- exposure {watch_id, breach_name, first_seen_at}
- alert idempotency key (watch_id, breach_name)
- All timestamps UTC.
"""

from __future__ import annotations

import enum
from datetime import UTC, datetime
from typing import Optional

from sqlalchemy import (
    JSON,
    TIMESTAMP,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.db.base import Base


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Plan(str, enum.Enum):
    FREE = "free"
    FAMILY = "family"


class ScanStatus(str, enum.Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class NotificationChannel(str, enum.Enum):
    EMAIL = "email"
    SMS = "sms"


class NotificationStatus(str, enum.Enum):
    PENDING = "pending"
    DELIVERED = "delivered"
    FAILED = "failed"


class WatchStatus(str, enum.Enum):
    ACTIVE = "active"
    PENDING = "pending"
    DELETED = "deleted"


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    email_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    email_digest: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    plan: Mapped[Plan] = mapped_column(Enum(Plan, native_enum=False, length=16), default=Plan.FREE, nullable=False)
    plan_entitlements: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    # Optional SMS destination (Family plan); encrypted like emails. Never logged.
    phone_encrypted: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # SMS is only sent to a number whose owner proved control with a one-time code (keyed digest, never the code).
    phone_verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    phone_code_digest: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    phone_code_expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    phone_code_sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    phone_code_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # Explicit opt-in to sending watched emails to HIBP (direct lookup). None = not consented.
    hibp_consent_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    # Set when the owner proves control of the address; login is refused until then.
    email_verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    watches: Mapped[list["WatchedEmail"]] = relationship(
        "WatchedEmail", back_populates="user", cascade="all, delete-orphan"
    )
    auth_sessions: Mapped[list["AuthSession"]] = relationship(cascade="all, delete-orphan")
    password_reset_tokens: Mapped[list["PasswordResetToken"]] = relationship(cascade="all, delete-orphan")
    email_verification_tokens: Mapped[list["EmailVerificationToken"]] = relationship(cascade="all, delete-orphan")
    verification_tokens: Mapped[list["VerificationToken"]] = relationship(
        "VerificationToken", back_populates="user", cascade="all, delete-orphan"
    )

    __table_args__ = (CheckConstraint("length(email_digest) = 64", name="ck_users_email_digest_len"),)


class WatchedEmail(Base):
    __tablename__ = "watches"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    email_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    email_digest: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[WatchStatus] = mapped_column(Enum(WatchStatus, native_enum=False, length=16), default=WatchStatus.PENDING, nullable=False)
    last_scan_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    scan_status: Mapped[ScanStatus] = mapped_column(Enum(ScanStatus, native_enum=False, length=16), default=ScanStatus.QUEUED, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    user: Mapped["User"] = relationship("User", back_populates="watches")
    verification_tokens: Mapped[list["VerificationToken"]] = relationship(
        "VerificationToken", back_populates="watch", cascade="all, delete-orphan"
    )
    exposures: Mapped[list["Exposure"]] = relationship(
        "Exposure", back_populates="watch", cascade="all, delete-orphan"
    )
    scans: Mapped[list["Scan"]] = relationship("Scan", back_populates="watch", cascade="all, delete-orphan")
    notifications: Mapped[list["Notification"]] = relationship(
        "Notification", back_populates="watch", cascade="all, delete-orphan"
    )

    __table_args__ = (
        # One digest per user (allows same email on different users, but not duplicates per user)
        UniqueConstraint("user_id", "email_digest", name="uq_watches_user_email_digest"),
        CheckConstraint("length(email_digest) = 64", name="ck_watches_email_digest_len"),
    )

    @property
    def is_verified(self) -> bool:
        return self.verified_at is not None


class VerificationToken(Base):
    __tablename__ = "verification_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    watch_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("watches.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(Text, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    resend_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    watch: Mapped["WatchedEmail"] = relationship("WatchedEmail", back_populates="verification_tokens")
    user: Mapped["User"] = relationship("User", back_populates="verification_tokens")

    __table_args__ = (CheckConstraint("attempts >= 0", name="ck_vt_attempts_non_negative"),)


class Breach(Base):
    __tablename__ = "breaches"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    provider_breach_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    breach_date: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    added_date: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    data_classes: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    provider: Mapped[str] = mapped_column(String(64), default="mock", nullable=False)
    provider_url: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

    exposures: Mapped[list["Exposure"]] = relationship("Exposure", back_populates="breach")


class Exposure(Base):
    __tablename__ = "exposures"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    watch_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("watches.id", ondelete="CASCADE"), nullable=False, index=True
    )
    breach_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("breaches.id", ondelete="CASCADE"), nullable=False, index=True
    )
    breach_name: Mapped[str] = mapped_column(String(255), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )
    scan_metadata: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)

    watch: Mapped["WatchedEmail"] = relationship("WatchedEmail", back_populates="exposures")
    breach: Mapped["Breach"] = relationship("Breach", back_populates="exposures")

    __table_args__ = (
        UniqueConstraint("watch_id", "breach_id", name="uq_exposures_watch_breach"),
    )


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    watch_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("watches.id", ondelete="CASCADE"), nullable=False, index=True
    )
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[ScanStatus] = mapped_column(Enum(ScanStatus, native_enum=False, length=16), default=ScanStatus.QUEUED, nullable=False)
    provider: Mapped[str] = mapped_column(String(64), default="mock", nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    watch: Mapped["WatchedEmail"] = relationship("WatchedEmail", back_populates="scans")

    __table_args__ = (CheckConstraint("attempts >= 0", name="ck_scans_attempts_non_negative"),)


class Notification(Base):
    __tablename__ = "notifications"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    watch_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("watches.id", ondelete="CASCADE"), nullable=False, index=True
    )
    breach_name: Mapped[str] = mapped_column(String(255), nullable=False)
    channel: Mapped[NotificationChannel] = mapped_column(Enum(NotificationChannel, native_enum=False, length=16), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False, unique=True, index=True)
    status: Mapped[NotificationStatus] = mapped_column(
        Enum(NotificationStatus, native_enum=False, length=16), default=NotificationStatus.PENDING, nullable=False
    )
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    delivered_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    watch: Mapped["WatchedEmail"] = relationship("WatchedEmail", back_populates="notifications")
    deliveries: Mapped[list["NotificationDelivery"]] = relationship(
        "NotificationDelivery", back_populates="notification", cascade="all, delete-orphan"
    )

    __table_args__ = (
        UniqueConstraint("watch_id", "breach_name", name="uq_notifications_watch_breach"),
        CheckConstraint("attempts >= 0", name="ck_notifications_attempts_non_negative"),
    )


class NotificationDelivery(Base):
    """One delivery attempt-track per channel for a logical alert (Notification).

    Notification is unique per (watch_id, breach_name): that is the logical alert.
    Retries touch only this row, so a retry can never create a second logical alert.
    """

    __tablename__ = "notification_deliveries"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    notification_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("notifications.id", ondelete="CASCADE"), nullable=False, index=True
    )
    channel: Mapped[NotificationChannel] = mapped_column(Enum(NotificationChannel, native_enum=False, length=16), nullable=False)
    status: Mapped[NotificationStatus] = mapped_column(
        Enum(NotificationStatus, native_enum=False, length=16), default=NotificationStatus.PENDING, nullable=False
    )
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    delivered_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    notification: Mapped["Notification"] = relationship("Notification", back_populates="deliveries")

    __table_args__ = (
        UniqueConstraint("notification_id", "channel", name="uq_deliveries_notification_channel"),
        CheckConstraint("attempts >= 0", name="ck_deliveries_attempts_non_negative"),
    )


class AuthSession(Base):
    """Server-side session. `id` is a keyed digest of the cookie token; the token itself is never stored."""

    __tablename__ = "auth_sessions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class AuthThrottle(Base):
    """Failure counters and lockouts. Keys contain keyed digests only (no emails or IPs)."""

    __tablename__ = "auth_throttle"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    failures: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    lockouts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)


class PasswordResetToken(Base):
    """Single-use, expiring reset token. Only a keyed digest of the token is stored."""

    __tablename__ = "password_reset_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class EmailVerificationToken(Base):
    """Single-use, expiring account-email verification token (only a keyed digest is stored)."""

    __tablename__ = "email_verification_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditEvent(Base):
    """Security event trail. Holds keyed digests and short codes only: no emails, IPs, tokens or passwords."""

    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)
    event: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    outcome: Mapped[str] = mapped_column(String(20), nullable=False)  # success | failure | blocked
    user_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True, index=True)  # no FK: survives deletion, nulled by it
    acct_digest: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    ip_digest: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    detail: Mapped[Optional[str]] = mapped_column(String(60), nullable=True)  # fixed codes, never free text



class Subscription(Base):
    """Billing state. Changed only by verified webhook events; `users.plan` is derived from it."""

    __tablename__ = "subscriptions"

    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    provider: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)  # active | past_due | canceled
    provider_subscription_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    current_period_end: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    cancel_at_period_end: Mapped[bool] = mapped_column(default=False, nullable=False)
    last_event_at: Mapped[int] = mapped_column(default=0, nullable=False)  # provider timestamp of the newest applied event
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)


class CheckoutSession(Base):
    """A checkout WE started for a user. A completion event is honoured only for a session we issued to that same user."""

    __tablename__ = "checkout_sessions"

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    provider: Mapped[str] = mapped_column(String(16), nullable=False)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")  # pending | completed | failed
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class BillingEvent(Base):
    """Every webhook event id is recorded once: a redelivered event is a no-op (idempotency)."""

    __tablename__ = "billing_events"

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    provider: Mapped[str] = mapped_column(String(16), nullable=False)
    type: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
