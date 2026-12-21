"""Phone number ownership: a one-time code is texted to the number and must be entered before any alert SMS is sent.

The code is stored only as a keyed digest, expires after 10 minutes, allows 5 wrong tries and can be re-sent at
most once a minute. The number is encrypted like emails and never logged.
"""

from __future__ import annotations

import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from backend.app.core.security import encrypt_email, keyed_digest
from backend.app.db.models import User

E164 = re.compile(r"^\+[1-9]\d{7,14}$")
CODE_TTL = timedelta(minutes=10)
RESEND_AFTER = timedelta(seconds=60)
MAX_ATTEMPTS = 5


class PhoneError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code  # invalid-number | too-soon | no-pending-code | wrong-code | expired


def normalise(raw: str) -> str:
    s = re.sub(r"[\s().-]", "", raw or "")
    if not E164.match(s):
        raise PhoneError("invalid-number")
    return s


def _aware(d: datetime | None) -> datetime | None:
    return d.replace(tzinfo=timezone.utc) if d is not None and d.tzinfo is None else d


def _digest(user_id: str, code: str) -> str:
    return keyed_digest("phone-code", f"{user_id}:{code}")


def start(db: Session, user: User, raw_number: str, now: datetime | None = None) -> tuple[str, str]:
    """Store the (unverified) number and issue a code. Returns (e164, code); the caller texts the code."""
    now = now or datetime.now(timezone.utc)
    number = normalise(raw_number)
    sent = _aware(user.phone_code_sent_at)
    if sent and now - sent < RESEND_AFTER:
        raise PhoneError("too-soon")
    code = f"{secrets.randbelow(10**6):06d}"
    user.phone_encrypted = encrypt_email(number)
    user.phone_verified_at = None
    user.phone_code_digest = _digest(user.id, code)
    user.phone_code_expires_at = now + CODE_TTL
    user.phone_code_sent_at = now
    user.phone_code_attempts = 0
    db.commit()
    return number, code


def confirm(db: Session, user: User, code: str, now: datetime | None = None) -> None:
    now = now or datetime.now(timezone.utc)
    if not user.phone_code_digest:
        raise PhoneError("no-pending-code")
    exp = _aware(user.phone_code_expires_at)
    if exp is None or now > exp or user.phone_code_attempts >= MAX_ATTEMPTS:
        _clear_code(user)
        db.commit()
        raise PhoneError("expired")
    if not hmac.compare_digest(user.phone_code_digest, _digest(user.id, (code or "").strip())):
        user.phone_code_attempts += 1
        db.commit()
        raise PhoneError("wrong-code")
    _clear_code(user)
    user.phone_verified_at = now
    db.commit()


def remove(db: Session, user: User) -> None:
    user.phone_encrypted = None
    user.phone_verified_at = None
    _clear_code(user)
    db.commit()


def _clear_code(user: User) -> None:
    user.phone_code_digest = user.phone_code_expires_at = None
    user.phone_code_attempts = 0


def mask(number: str) -> str:
    return f"{number[:2]}{'*' * max(len(number) - 6, 0)}{number[-4:]}"
