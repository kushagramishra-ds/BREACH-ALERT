"""Password rules that depend on who the user is (the breached-password check covers everything else)."""

from __future__ import annotations

import re


class WeakPassword(ValueError):
    """Raised before any one-time token is consumed, so the user can simply try another password."""


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def contains_identity(password: str, email: str) -> bool:
    """True if the password is, or contains, the user's address or the local part of it (4+ characters)."""
    p, e = _norm(password), email.strip().lower()
    local = _norm(e.split("@", 1)[0])
    return bool(p) and (_norm(e) in p or (len(local) >= 4 and local in p))


def check(password: str, email: str) -> None:
    if contains_identity(password, email):
        raise WeakPassword("password contains the account email")
