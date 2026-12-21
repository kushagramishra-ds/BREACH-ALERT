"""Cookie names and CSRF helpers. Sessions themselves live in the database (services/sessions.py)."""

from __future__ import annotations

import secrets

CSRF_COOKIE = "ba_csrf"
CSRF_HEADER = "x-csrf-token"


def session_cookie_name(secure: bool) -> str:
    # The __Host- prefix makes browsers require Secure + Path=/ and no Domain: the cookie
    # cannot be overwritten from a subdomain or over plain HTTP.
    return "__Host-ba_session" if secure else "ba_session"


def new_csrf() -> str:
    return secrets.token_urlsafe(24)
