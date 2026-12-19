"""DB-backed adapters used by the worker: resolving a job's watch and listing eligible watches."""

from __future__ import annotations

from typing import Optional

from sqlalchemy import select

from backend.app.core.security import decrypt_email
from backend.app.db.models import Plan, User, WatchedEmail, WatchStatus
from backend.app.jobs.job_queue import Job
from backend.app.providers.base import LookupRequest


def _session():
    from backend.app.db.session import get_session_factory

    return get_session_factory()()


def db_resolve_request(job: Job) -> Optional[LookupRequest]:
    """Load the watch and decrypt its email in memory only. None if deleted/unverified.

    consent_to_share_email is true only if the user opted in (users.hibp_consent_at); otherwise
    a live HIBP adapter refuses (consent_required) instead of sharing the email unasked.
    """
    db = _session()
    try:
        w = db.get(WatchedEmail, job.watch_id)
        if w is None or w.status == WatchStatus.DELETED or w.verified_at is None:
            return None
        user = db.get(User, w.user_id)
        consent = bool(user and user.hibp_consent_at)
        return LookupRequest(watch_id=w.id, email=decrypt_email(w.email_encrypted), consent_to_share_email=consent)
    finally:
        db.close()


def db_eligible_watch_ids() -> list[str]:
    """Family-plan, verified, non-deleted watches (Free is manual-only)."""
    db = _session()
    try:
        q = (
            select(WatchedEmail.id)
            .join(User, User.id == WatchedEmail.user_id)
            .where(User.plan == Plan.FAMILY, WatchedEmail.verified_at.is_not(None),
                   WatchedEmail.status != WatchStatus.DELETED)
        )
        return list(db.scalars(q))
    finally:
        db.close()
