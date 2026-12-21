"""Account email verification: random single-use tokens, stored only as keyed digests, time-limited."""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from backend.app.core.config import get_settings
from backend.app.db.models import EmailVerificationToken, User
from backend.app.core.security import hash_password, keyed_digest


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def issue(db: Session, user: User, now: Optional[datetime] = None) -> str:
    """New token for the user; earlier unused tokens are voided."""
    now = now or _now()
    db.execute(update(EmailVerificationToken).where(EmailVerificationToken.user_id == user.id,
                                                    EmailVerificationToken.used_at.is_(None)).values(used_at=now))
    token = secrets.token_urlsafe(32)
    db.add(EmailVerificationToken(id=secrets.token_hex(16), user_id=user.id, token_hash=keyed_digest("emailverify", token),
                                  created_at=now, expires_at=now + timedelta(hours=get_settings().email_verification_ttl_hours)))
    db.commit()
    return token


def confirm(db: Session, token: str, password: str, now: Optional[datetime] = None) -> Optional[User]:
    """Consume the token, mark the address verified and set the password chosen *now* by the person holding the
    link (anyone could have pre-registered this address with a password of their own). None for unknown, expired
    or used tokens."""
    now = now or _now()
    if not token or len(token) > 200:
        return None
    row = db.scalar(select(EmailVerificationToken).where(EmailVerificationToken.token_hash == keyed_digest("emailverify", token)))
    if row is None or row.used_at is not None or _aware(row.expires_at) <= now:
        return None
    from backend.app.core import password_rules
    from backend.app.core.security import decrypt_email
    owner = db.get(User, row.user_id)
    password_rules.check(password, decrypt_email(owner.email_encrypted))  # before the claim: the link stays usable
    claimed = db.execute(update(EmailVerificationToken).where(EmailVerificationToken.id == row.id,
                                                              EmailVerificationToken.used_at.is_(None)).values(used_at=now)).rowcount
    if claimed != 1:  # lost a race: single use holds
        db.rollback()
        return None
    user = db.get(User, row.user_id)
    if user.email_verified_at is None:
        user.email_verified_at = now
        user.password_hash = hash_password(password)
    db.commit()
    return user
