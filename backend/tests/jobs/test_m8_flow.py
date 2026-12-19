"""Scan job -> persisted exposure -> one alert -> delivery, through the real worker path."""

import os
from datetime import datetime, timedelta, timezone

os.environ.setdefault("BREACHALERT_ENCRYPTION_KEY", "-CAuIGuGJjbpKszBMsHFtA_27b2drvGBtI_FRv4yIcw=")
os.environ.setdefault("BREACHALERT_HMAC_KEY", "test_hmac_key_32_chars_minimum!")

from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.core.security import email_digest, encrypt_email
from backend.app.db.base import Base
from backend.app.db.models import Exposure, Notification, NotificationStatus, Plan, User, WatchedEmail
from backend.app.jobs.handler import LookupJobHandler
from backend.app.jobs.job_queue import JobQueue
from backend.app.jobs.rate_limit import ProviderRateLimiter
from backend.app.jobs.worker import Worker
from backend.app.notifications.outbox import dispatch_due
from backend.app.notifications.senders import MockSender
from backend.app.providers.base import LookupRequest
from backend.app.providers.mock import MockProvider
from backend.app.services.scan_results import record_result

T = 1_800_000_000.0
BREACH = {"Name": "FictionalNotes", "BreachDate": "2026-02-01", "AddedDate": "2026-03-01", "DataClasses": ["Passwords"]}


def test_scheduled_rescans_yield_exactly_one_alert_and_one_email(r):
    eng = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(eng)
    Session = sessionmaker(bind=eng)
    with Session() as db:
        db.add(User(id="u1", email_encrypted=encrypt_email("owner@example.test"), email_digest=email_digest("o"),
                    password_hash="x", plan=Plan.FREE))
        db.add(WatchedEmail(id="a1", user_id="u1", email_encrypted=encrypt_email("alex@example.test"),
                            email_digest=email_digest("w"), verified_at=datetime.now(timezone.utc)))
        db.commit()

    def on_result(job, result):
        with Session() as db:
            record_result(db, job.watch_id, result)

    provider = MockProvider([{"email_id": "a1", "http_status": 200, "breaches": [BREACH]}])
    q = JobQueue(r)
    handler = LookupJobHandler(lambda j: LookupRequest(j.watch_id, "alex@example.test"), provider, on_result=on_result)
    w = Worker(q, ProviderRateLimiter(r, "mock", 100), handler, r, jitter=lambda: 0.0)

    for i in range(3):  # three daily scheduled scans (bypass cache) all see the same breach
        q.enqueue("a1", kind="scheduled", now=T + i)
        assert w.process_one(T + i) == "done"

    email = MockSender("email")
    with Session() as db:
        assert db.scalar(select(func.count()).select_from(Exposure)) == 1
        assert db.scalar(select(func.count()).select_from(Notification)) == 1
        dispatch_due(db, {"email": email, "sms": MockSender("sms")})
        dispatch_due(db, {"email": email, "sms": MockSender("sms")}, datetime.now(timezone.utc) + timedelta(days=1))
        assert db.scalar(select(Notification.status)) == NotificationStatus.DELIVERED
    assert len(email.sent) == 1 and "Change affected passwords" in email.sent[0].body
