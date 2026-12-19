"""Watch service for Milestone 4.

Responsibilities:
- Watch CRUD, email encryption + HMAC digest, verification flow.
- Plan limit enforcement (free: 1 watch; family: 5).
- Ownership checks scoped to user_id.
"""

from __future__ import annotations

from backend.app.schemas.plan import entitlements_for

from datetime import UTC, datetime
from typing import Optional
import secrets

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.db.models import (
    WatchedEmail,
    User,
    VerificationToken,
    Exposure,
    Scan,
    Notification,
    WatchStatus,
    ScanStatus,
    NotificationStatus,
)
from backend.app.core.security import encrypt_email, decrypt_email, email_digest, hash_token, token_expiry


def _as_utc(d: datetime) -> datetime:
    """SQLite returns naive datetimes; treat them as UTC."""
    return d if d.tzinfo else d.replace(tzinfo=UTC)


class WatchService:
    def __init__(self, db: Session):
        self.db = db

    def create_watch(self, email: str, user_id: str) -> tuple[Optional[str], bool]:
        """Create a new watch record. Returns (watch_id, success)."""
        # Basic email format validation
        if "@" not in email or "." not in email.split("@")[1]:
            return None, False

        # Encrypt at rest
        encrypted = encrypt_email(email)

        # Compute keyed digest
        digest = email_digest(email.lower())

        # Check plan limits
        user = self.db.query(User).filter(User.id == user_id).first()
        if user:
            # Derive limits from the plan itself; plan_entitlements column is not authoritative.
            plan = getattr(user.plan, "value", user.plan)
            max_watches = entitlements_for(str(plan).lower()).max_watches
            current = self.db.query(WatchedEmail).filter(WatchedEmail.user_id == user_id).count()
            if current >= max_watches:
                return None, False

        # Opaque id
        watch_id = f"wat_{secrets.token_hex(12)}"

        watch = WatchedEmail(
            id=watch_id,
            user_id=user_id,
            email_encrypted=encrypted,
            email_digest=digest,
            verified_at=None,
            status=WatchStatus.PENDING,
            last_scan_at=None,
            scan_status=ScanStatus.QUEUED,
            created_at=datetime.now(UTC),
            updated_at=datetime.now(UTC),
        )
        self.db.add(watch)
        self.db.commit()
        self.db.refresh(watch)
        return watch_id, True  # unverified until real verification

    def verify_watch(self, watch_id: str, token: str) -> bool:
        """Verify via token (single-use, expiry). Returns True if valid."""
        watch = self.db.query(WatchedEmail).filter(WatchedEmail.id == watch_id).first()
        if not watch:
            return False

        tokens = self.db.query(VerificationToken).filter(VerificationToken.watch_id == watch_id).all()
        for t in tokens:
            if t.used_at:
                continue  # already used
            if t.expires_at and _as_utc(t.expires_at) < datetime.now(UTC):
                continue  # expired
            if secrets.compare_digest(t.token_hash, hash_token(token)):
                t.used_at = datetime.now(UTC)
                t.attempts += 1
                watch.verified_at = datetime.now(UTC)
                watch.status = WatchStatus.ACTIVE
                self.db.commit()
                return True
        return False

    def list_watches(self, user_id: str) -> list[WatchedEmail]:
        return list(self.db.query(WatchedEmail).filter(WatchedEmail.user_id == user_id).all())

    def get_watch(self, watch_id: str, user_id: Optional[str] = None) -> Optional[WatchedEmail]:
        query = self.db.query(WatchedEmail).filter(WatchedEmail.id == watch_id)
        if user_id:
            query = query.filter(WatchedEmail.user_id == user_id)
        return query.first()

    def delete_watch(self, watch_id: str, user_id: Optional[str] = None) -> bool:
        query = self.db.query(WatchedEmail).filter(WatchedEmail.id == watch_id)
        if user_id:
            query = query.filter(WatchedEmail.user_id == user_id)
        watch = query.first()
        if not watch:
            return False
        # Cascade deletes related exposures, scans, notifications (via DB cascade)
        self.db.delete(watch)
        self.db.commit()
        return True

    def add_notification(self, watch_id: str, breach_name: str, channel: str = "email") -> int:
        """Create an outbox entry (idempotent on (watch_id, breach_name)). Returns attempt count."""
        existing_key = f"{watch_id}:{breach_name}"
        existing = self.db.query(Notification).filter(Notification.idempotency_key == existing_key).first()
        if existing is None:
            notification = Notification(
                id=f"not_{secrets.token_hex(12)}",
                watch_id=watch_id,
                breach_name=breach_name,
                channel=channel,
                idempotency_key=existing_key,
                status=NotificationStatus.PENDING,
                attempts=0,
                last_error=None,
                created_at=datetime.now(UTC),
                delivered_at=None,
            )
            self.db.add(notification)
            self.db.commit()
            return 1
        else:
            existing.status = NotificationStatus.DELIVERED
            existing.delivered_at = datetime.now(UTC)
            self.db.commit()
            return existing.attempts + 1


class VerificationService:
    """Verification token creation and validation."""
    def __init__(self, db: Session):
        self.db = db

    def create_token(self, watch_id: str, user_id: str, ttl_minutes: int = 60 * 24) -> Optional[str]:
        """Create a verification token for a watch. Returns plain token (for email)."""
        watch = self.db.query(WatchedEmail).filter(WatchedEmail.id == watch_id, WatchedEmail.user_id == user_id).first()
        if not watch:
            return None

        plain_token = make_token()
        token_hash = hash_token(plain_token)

        token = VerificationToken(
            id=f"vt_{secrets.token_hex(12)}",
            watch_id=watch_id,
            user_id=user_id,
            token_hash=token_hash,
            expires_at=token_expiry(ttl_minutes),
            used_at=None,
            attempts=0,
            resend_count=0,
            created_at=datetime.now(UTC),
        )
        self.db.add(token)
        self.db.commit()
        return plain_token

    def validate_token(self, watch_id: str, token: str) -> bool:
        """Validate and consume a token. Returns True if valid and unused."""
        token_hash = hash_token(token)
        vt = self.db.query(VerificationToken).filter(
            VerificationToken.watch_id == watch_id,
            VerificationToken.token_hash == token_hash,
        ).first()
        if not vt:
            return False
        if vt.used_at:
            return False
        # Safe comparison - ensure both are timezone-aware or both naive
        exp = vt.expires_at
        now = datetime.now(UTC)
        if exp.tzinfo is not None:
            now = now.replace(tzinfo=None) if exp.tzinfo.utcoffset(now) is None else now
        elif exp.tzinfo is None and exp > datetime.now(UTC).replace(tzinfo=None):
            # Both naive: use naive comparison
            now = datetime.now().replace(tzinfo=None)
        if exp <= now:
            return False
        vt.used_at = datetime.now(UTC)
        vt.attempts += 1
        # Mark watch as verified
        watch = self.db.query(WatchedEmail).filter(WatchedEmail.id == watch_id).first()
        if watch:
            watch.verified_at = datetime.now(UTC)
            watch.status = WatchStatus.ACTIVE
        self.db.commit()
        return True


def make_token() -> str:
    return secrets.token_urlsafe(32)
