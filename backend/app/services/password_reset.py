"""Password reset: random single-use tokens, stored only as keyed digests, short-lived.

Confirming a reset revokes every session of the user, so a stolen session cannot outlive a
password change. The single-use guarantee is an atomic UPDATE ... WHERE used_at IS NULL.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from backend.app.core.config import get_settings
from backend.app.core.security import email_digest, hash_password, keyed_digest
from backend.app.db.models import PasswordResetToken, User
from backend.app.services.sessions import revoke_all


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def create_reset(db: Session, email: str, now: Optional[datetime] = None) -> Optional[tuple[User, str]]:
    """Returns (user, plaintext token) if the account exists, else None. Older tokens are voided."""
    now = now or _now()
    user = db.scalar(select(User).where(User.email_digest == email_digest(email)))
    if user is None:
        return None
    db.execute(update(PasswordResetToken).where(PasswordResetToken.user_id == user.id,
                                                PasswordResetToken.used_at.is_(None)).values(used_at=now))
    token = secrets.token_urlsafe(32)
    db.add(PasswordResetToken(id=secrets.token_hex(16), user_id=user.id, token_hash=keyed_digest("pwreset", token),
                              created_at=now, expires_at=now + timedelta(minutes=get_settings().password_reset_ttl_minutes)))
    db.commit()
    return user, token


def confirm_reset(db: Session, token: str, new_password: str, now: Optional[datetime] = None) -> Optional[User]:
    """Consume the token and set the password. None for unknown, expired or already-used tokens."""
    now = now or _now()
    if not token or len(token) > 200:
        return None
    row = db.scalar(select(PasswordResetToken).where(PasswordResetToken.token_hash == keyed_digest("pwreset", token)))
    if row is None or row.used_at is not None or _aware(row.expires_at) <= now:
        return None
    from backend.app.core import password_rules
    from backend.app.core.security import decrypt_email
    owner = db.get(User, row.user_id)
    password_rules.check(new_password, decrypt_email(owner.email_encrypted))  # before the claim: the link stays usable
    claimed = db.execute(update(PasswordResetToken).where(PasswordResetToken.id == row.id,
                                                          PasswordResetToken.used_at.is_(None)).values(used_at=now)).rowcount
    if claimed != 1:  # lost a race with another request using the same token
        db.rollback()
        return None
    user = db.get(User, row.user_id)
    user.password_hash = hash_password(new_password)
    db.commit()
    revoke_all(db, user.id, now=now)
    return user
