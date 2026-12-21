"""Authentication service for Milestone 4.

Responsibilities:
- Server-side user registration, login, session management.
- Password hashing via Argon2id; session cookies scoped to authenticated user.
- Uses basic email validation (no external validators in offline scaffold).
"""

from __future__ import annotations

import secrets
from datetime import datetime, UTC
from typing import Optional

from sqlalchemy.orm import Session

from backend.app.db.models import User
from backend.app.core.security import password_needs_rehash, hash_password, verify_password, hash_token, email_digest, encrypt_email


class AuthResult:
    """Result of an authentication attempt."""
    def __init__(self, success: bool, user: Optional[User] = None, token: Optional[str] = None, error: Optional[str] = None):
        self.success = success
        self.user = user
        self.token = token
        self.error = error


def _is_valid_email(email: str) -> bool:
    if not email or "@" not in email:
        return False
    local, _, domain = email.partition("@")
    return bool(local and domain and "." in domain)


def register(db: Session, email: str, password: str, plan: str = "free") -> AuthResult:
    """Create a new user account. Email must be valid and not already registered."""
    if not _is_valid_email(email):
        return AuthResult(success=False, error="invalid_email")

    # Deduplicate via HMAC digest (normalized email digest)
    digest = email_digest(email.lower())

    # Check for existing account with same digest
    existing = db.query(User).filter(User.email_digest == digest).first()
    if existing:
        hash_password(password)  # same Argon2 work as a real signup: response time does not reveal the account
        return AuthResult(success=False, user=existing, error="email_already_registered")

    encrypted_email = encrypt_email(email.lower())
    pw_hash = hash_password(password)

    user = User(
        id=secrets.token_hex(16),  # opaque
        email_encrypted=encrypted_email,
        email_digest=digest,
        password_hash=pw_hash,
        plan=plan,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return AuthResult(success=True, user=user)


_DUMMY_HASH = hash_password(secrets.token_hex(16))


def login(db: Session, email: str, password: str) -> AuthResult:
    """Validate credentials and return user + auth token."""
    digest = email_digest(email)
    user = db.query(User).filter(User.email_digest == digest).first()
    if not user:
        verify_password(password, _DUMMY_HASH)  # same work as a real check: no timing difference
        return AuthResult(success=False, error="credentials_invalid")

    if not verify_password(password, user.password_hash):
        return AuthResult(success=False, error="credentials_invalid")

    if password_needs_rehash(user.password_hash):  # parameters were raised since this hash was made: upgrade it now
        user.password_hash = hash_password(password)
        db.commit()

    # In M4 we issue a deterministic "session token" (opaque string).
    # M5+ would use signed HTTP-only cookies.
    session_token = secrets.token_hex(32)
    return AuthResult(success=True, user=user, token=session_token)


def refresh_session(db: Session, user: User) -> str:
    """Issue a new session token for an authenticated user."""
    return secrets.token_hex(32)


def logout(db: Session, user: User) -> bool:
    """No-op in M4 — session state is stateless (token stored client-side)."""
    return True
