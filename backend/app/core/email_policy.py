"""Production policy for transactional email via Brevo.

Brevo offers no per-message switch for click tracking / link rewriting, so account mail (which carries single-use
links) is only acceptable in production with a *recorded security decision*. A bare boolean is too easy to set, so the
decision needs an accountable person, a date, a reference, an expiry, and either evidence or a compensating control:

  disabled_by_provider  Brevo disabled link tracking for the account AND the operator received a real email and saw that
                        the link host is the application's own host (`..._OBSERVED_LINK_HOST` must equal it).
  risk_accepted         Links may pass through / be stored by Brevo; accepted only while token lifetimes stay short.

Nothing here can prove the decision is true: it makes a false or lazy one deliberate, attributable and time-limited.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Optional
from urllib.parse import urlparse

DECISIONS = ("disabled_by_provider", "risk_accepted")
MAX_AGE_DAYS = 180           # decisions expire: Brevo's behaviour and plans change
MAX_RESET_TTL_MINUTES = 30   # compensating controls that a risk acceptance depends on
MAX_VERIFY_TTL_HOURS = 24
_PLACEHOLDERS = {"todo", "tbd", "n/a", "na", "none", "null", "nil", "test", "testing", "changeme", "change-me", "xxx", "unknown",
                 "yes", "true", "ok", "approved", "reviewed", "me", "admin", "owner", "security", "placeholder", "example", "-", "."}


def _meaningful(value: Optional[str], minimum: int) -> bool:
    v = (value or "").strip().lower()
    return len(v) >= minimum and v not in _PLACEHOLDERS and len(set(v)) > 2


def frontend_host(settings) -> str:
    return (urlparse(settings.frontend_url).hostname or "").lower()


def tracking_problems(settings, today: Optional[date] = None) -> list[str]:
    """Problem codes; empty means a complete, current, internally consistent decision is on record."""
    today = today or datetime.now(timezone.utc).date()
    d = (settings.email_tracking_decision or "").strip()
    if not d:
        return ["brevo_tracking_decision_missing"]
    if d not in DECISIONS:
        return ["brevo_tracking_decision_invalid"]
    out: list[str] = []
    if not _meaningful(settings.email_tracking_decided_by, 3) or not _meaningful(settings.email_tracking_reference, 4):
        out.append("brevo_tracking_decision_incomplete")  # who decided and where it is recorded (ticket, ADR, ...)
    try:
        decided = date.fromisoformat((settings.email_tracking_decided_on or "").strip())
    except ValueError:
        out.append("brevo_tracking_decision_date_invalid")
    else:
        if decided > today + timedelta(days=1):  # one day of slack: an operator's local date can be ahead of UTC
            out.append("brevo_tracking_decision_date_in_future")
        elif (today - decided).days > MAX_AGE_DAYS:
            out.append("brevo_tracking_decision_expired")
    if d == "disabled_by_provider":
        host = (settings.email_tracking_observed_link_host or "").strip().lower()
        if not host or host != frontend_host(settings):
            out.append("brevo_tracking_evidence_mismatch")  # the link host seen in a real received email must be ours
    else:
        if settings.password_reset_ttl_minutes > MAX_RESET_TTL_MINUTES or settings.email_verification_ttl_hours > MAX_VERIFY_TTL_HOURS:
            out.append("brevo_tracking_risk_accepted_with_long_token_ttl")
    return out


def decision_summary(settings, today: Optional[date] = None) -> dict:
    """Safe for /ready: no names or references."""
    today = today or datetime.now(timezone.utc).date()
    try:
        age = (today - date.fromisoformat((settings.email_tracking_decided_on or "").strip())).days
    except ValueError:
        age = None
    return {"decision": settings.email_tracking_decision or None,
            "expires_in_days": None if age is None else MAX_AGE_DAYS - age}
