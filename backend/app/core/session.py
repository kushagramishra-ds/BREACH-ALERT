"""Stateless signed session tokens (HttpOnly cookie) and CSRF helpers.

token = "<user_id>.<expiry>.<hmac>", HMAC-SHA256 with a key derived from the server HMAC
secret for this purpose only. Logout clears the cookie; a copied token stays valid until
expiry, so the TTL is short. Cookie flags are set in api/deps.py.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from typing import Optional

from backend.app.core.security import _hmac_key

SESSION_COOKIE = "ba_session"
CSRF_COOKIE = "ba_csrf"
CSRF_HEADER = "x-csrf-token"
SESSION_TTL_SECONDS = 12 * 3600


def _sign(payload: str) -> str:
    key = hmac.new(_hmac_key(), b"breachalert/session/v1", hashlib.sha256).digest()
    return hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()


def issue(user_id: str, now: Optional[float] = None, ttl: int = SESSION_TTL_SECONDS) -> str:
    payload = f"{user_id}.{int((now if now is not None else time.time()) + ttl)}"
    return f"{payload}.{_sign(payload)}"


def verify(token: Optional[str], now: Optional[float] = None) -> Optional[str]:
    """Return the user id for a valid, unexpired token, else None."""
    if not token or token.count(".") != 2:
        return None
    user_id, exp, sig = token.split(".")
    if not hmac.compare_digest(sig, _sign(f"{user_id}.{exp}")):
        return None
    try:
        if int(exp) < (now if now is not None else time.time()):
            return None
    except ValueError:
        return None
    return user_id


def new_csrf() -> str:
    return secrets.token_urlsafe(24)
