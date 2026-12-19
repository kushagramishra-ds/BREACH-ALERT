"""Persist a provider LookupResult: scan record, breaches, exposures and (new only) alerts.

One transaction per result. Failed lookups record a failed scan and never touch exposures.
Idempotent: re-recording the same result adds no exposure or alert (unique constraints
back this up if two workers race).
"""

from __future__ import annotations

import logging
import secrets
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.db.models import Breach, Exposure, Scan, ScanStatus, WatchedEmail
from backend.app.jobs.job_queue import Job
from backend.app.notifications.outbox import create_alert
from backend.app.providers.base import LookupResult

log = logging.getLogger("breachalert.scan")


def _dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        d = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def record_result(db: Session, watch_id: str, result: LookupResult, now: Optional[datetime] = None) -> int:
    """Returns the number of NEW exposures (= new logical alerts) created."""
    now = now or datetime.now(timezone.utc)
    watch = db.get(WatchedEmail, watch_id)
    if watch is None:
        return 0
    ok = result.outcome.is_success
    db.add(Scan(
        watch_id=watch_id, requested_at=now, completed_at=now, provider=result.provider, attempts=1,
        status=ScanStatus.COMPLETED if ok else ScanStatus.FAILED, error=None if ok else result.outcome.value,
    ))
    new = 0
    if ok:
        for b in result.breaches:
            breach = db.scalar(select(Breach).where(Breach.name == b.name))
            if breach is None:
                breach = Breach(
                    id=secrets.token_hex(16), name=b.name, breach_date=_dt(b.breach_date), added_date=_dt(b.added_date),
                    data_classes=list(b.data_classes), provider=result.provider,
                )
                db.add(breach)
                db.flush()
            exp = db.scalar(select(Exposure).where(Exposure.watch_id == watch_id, Exposure.breach_id == breach.id))
            if exp is not None:
                exp.last_seen_at = now
                continue
            db.add(Exposure(id=secrets.token_hex(16), watch_id=watch_id, breach_id=breach.id, breach_name=b.name,
                            first_seen_at=now, last_seen_at=now))
            if create_alert(db, watch, b.name, now) is not None:
                new += 1
        watch.last_scan_at = now
    watch.scan_status = ScanStatus.COMPLETED if ok else ScanStatus.FAILED
    try:
        db.commit()
    except IntegrityError:  # another worker recorded the same exposure first: nothing more to do
        db.rollback()
        log.info("scan result already recorded watch=%s", watch_id)
        return 0
    return new


def db_on_result(job: Job, result: LookupResult) -> None:
    from backend.app.db.session import get_session_factory

    db = get_session_factory()()
    try:
        record_result(db, job.watch_id, result)
    finally:
        db.close()
