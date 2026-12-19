"""Milestone 8: recommendations, outbox idempotency, delivery state/retry, channel plan rules."""

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

os.environ.setdefault("BREACHALERT_ENCRYPTION_KEY", "-CAuIGuGJjbpKszBMsHFtA_27b2drvGBtI_FRv4yIcw=")
os.environ.setdefault("BREACHALERT_HMAC_KEY", "test_hmac_key_32_chars_minimum!")
ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import httpx
import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.core.security import email_digest, encrypt_email
from backend.app.db.base import Base
from backend.app.db.models import (
    Exposure, Notification, NotificationDelivery as D, NotificationStatus as S, Plan, Scan, User, WatchedEmail,
)
from backend.app.notifications.base import Message, SendResult
from backend.app.notifications.outbox import backoff_seconds, dispatch_due
from backend.app.notifications.senders import MockSender, SendGridSender, TwilioSender, build_senders
from backend.app.notifications.templates import render_email, render_sms
from backend.app.providers.base import LookupOutcome as O, LookupResult, NormalizedBreach
from backend.app.services.recommendations import recommend, recommend_text
from backend.app.services.scan_results import record_result

T = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
NOTES = NormalizedBreach("FictionalNotes", "2026-02-01", "2026-03-01", ("Email addresses", "Passwords"))
CARDS = NormalizedBreach("ShopLeak", "2026-01-01", None, ("Credit cards",))


def match(*breaches, simulated=True):
    return LookupResult(O.MATCH, "mock", breaches=tuple(breaches), simulated=simulated)


@pytest.fixture
def db():
    eng = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(eng)
    s = sessionmaker(bind=eng)()
    yield s
    s.close()


def add_watch(db, plan=Plan.FREE, phone="+15550100", wid="a1"):
    uid = f"u_{wid}"
    db.add(User(id=uid, email_encrypted=encrypt_email("owner@example.test"), email_digest=email_digest(uid + "o"),
                password_hash="x", plan=plan, phone_encrypted=encrypt_email(phone) if phone else None))
    db.add(WatchedEmail(id=wid, user_id=uid, email_encrypted=encrypt_email("alex@example.test"),
                        email_digest=email_digest(uid + "w"), verified_at=T))
    db.commit()
    return wid


def senders():
    return {"email": MockSender("email"), "sms": MockSender("sms")}


def count(db, model):
    return db.scalar(select(func.count()).select_from(model))


# --- recommendations -------------------------------------------------------------

def test_password_and_card_advice_present_and_ordered():
    ids = [r.id for r in recommend(["Passwords", "Credit cards"])]
    assert ids[:2] == ["passwords", "payment-cards"] and "phishing" in ids


def test_recommendations_are_deterministic_deduped_and_case_insensitive():
    a = recommend(["PASSWORDS", "passwords", " Password hints "])
    assert a == recommend(["Password hints", "Passwords"]) and [r.id for r in a] == ["passwords"]


def test_unknown_or_empty_classes_get_generic_advice_not_an_error():
    assert [r.id for r in recommend([])] == ["general"] == [r.id for r in recommend(["Quantum keys"])]


def test_advice_does_not_overstate():
    text = " ".join(recommend_text(["Passwords", "Credit cards", "Social security numbers", "Bank account numbers"])).lower()
    for banned in ("guarantee", "you will be", "your data was stolen", "legally", "you are entitled", "100%"):
        assert banned not in text
    assert "consider" in text and "region" in text  # hedged, jurisdiction-neutral wording


# --- alerts: one logical alert per (watch, breach) -----------------------------------

def test_new_exposure_creates_one_alert_and_email_delivery(db):
    wid = add_watch(db)
    assert record_result(db, wid, match(NOTES), T) == 1
    n = db.scalar(select(Notification))
    assert (n.watch_id, n.breach_name, n.status) == (wid, "FictionalNotes", S.PENDING)
    assert [d.channel.value for d in n.deliveries] == ["email"] and count(db, Exposure) == 1


def test_duplicate_scans_create_no_second_exposure_or_alert(db):
    wid = add_watch(db)
    record_result(db, wid, match(NOTES), T)
    for i in range(3):
        assert record_result(db, wid, match(NOTES), T + timedelta(hours=i + 1)) == 0
    assert (count(db, Exposure), count(db, Notification), count(db, D), count(db, Scan)) == (1, 1, 1, 4)


def test_second_breach_gets_its_own_alert(db):
    wid = add_watch(db)
    record_result(db, wid, match(NOTES), T)
    assert record_result(db, wid, match(NOTES, CARDS), T) == 1 and count(db, Notification) == 2


def test_failed_scan_records_failure_and_leaves_exposures_and_alerts(db):
    wid = add_watch(db)
    record_result(db, wid, match(NOTES), T)
    assert record_result(db, wid, LookupResult(O.UNAVAILABLE, "mock"), T) == 0
    assert (count(db, Exposure), count(db, Notification)) == (1, 1)
    assert db.scalars(select(Scan.error).order_by(Scan.id)).all() == [None, "unavailable"]


def test_no_match_creates_nothing(db):
    wid = add_watch(db)
    assert record_result(db, wid, LookupResult(O.NO_MATCH, "mock"), T) == 0
    assert (count(db, Exposure), count(db, Notification)) == (0, 0)


def test_unknown_watch_is_ignored(db):
    assert record_result(db, "nope", match(NOTES), T) == 0


# --- channel plan rules -----------------------------------------------------------------

def test_sms_only_for_family_with_phone(db):
    record_result(db, add_watch(db, Plan.FAMILY, "+15550100", "f1"), match(NOTES), T)
    record_result(db, add_watch(db, Plan.FREE, "+15550101", "x1"), match(NOTES), T)
    record_result(db, add_watch(db, Plan.FAMILY, None, "f2"), match(NOTES), T)
    chans = {n.watch_id: sorted(d.channel.value for d in n.deliveries) for n in db.scalars(select(Notification))}
    assert chans == {"f1": ["email", "sms"], "x1": ["email"], "f2": ["email"]}


# --- delivery, state, retry --------------------------------------------------------------

def run(db, s, now=T, **kw):
    return dispatch_due(db, s, now, **{"backoff_base": 60, "backoff_max": 3600, **kw})


def test_delivery_sends_masked_content_with_recs_and_marks_delivered(db):
    wid = add_watch(db, Plan.FAMILY)
    record_result(db, wid, match(NOTES), T)
    s = senders()
    assert run(db, s)["delivered"] == 2
    (em,), (sm,) = s["email"].sent, s["sms"].sent
    assert em.to == "owner@example.test" and sm.to == "+15550100"
    assert "al***@example.test" in em.body and "alex@example.test" not in em.body + sm.body
    assert "Change affected passwords" in em.body and "SIMULATED" in em.subject and "SIMULATED" in sm.body
    n = db.scalar(select(Notification))
    assert n.status == S.DELIVERED and n.delivered_at is not None and n.attempts == 2
    assert "owner@example.test" not in repr(em)  # Message repr hides destination/body


def test_delivered_alerts_are_not_resent(db):
    record_result(db, add_watch(db), match(NOTES), T)
    s = senders()
    run(db, s); run(db, s, T + timedelta(days=1)); record_result(db, "a1", match(NOTES), T + timedelta(days=1))
    run(db, s, T + timedelta(days=2))
    assert len(s["email"].sent) == 1


def test_retryable_failure_backs_off_then_succeeds_without_new_alert(db):
    record_result(db, add_watch(db), match(NOTES), T)
    s = senders()
    s["email"].fail_next = [SendResult(False, True, "provider status 503")]
    assert run(db, s)["retry"] == 1
    d = db.scalar(select(D)); db.refresh(d)
    assert d.status == S.PENDING and d.attempts == 1 and d.last_error == "provider status 503"
    assert run(db, s, T + timedelta(seconds=30))["delivered"] == 0           # not due yet
    assert run(db, s, T + timedelta(seconds=61))["delivered"] == 1
    assert count(db, Notification) == 1 and db.scalar(select(Notification)).status == S.DELIVERED


def test_retries_are_bounded_then_failed_and_visible(db):
    record_result(db, add_watch(db), match(NOTES), T)
    s = senders()
    s["email"].fail_next = [SendResult(False, True, "provider status 503")] * 10
    t = T
    for _ in range(3):
        run(db, s, t, max_attempts=3); t += timedelta(hours=2)
    n = db.scalar(select(Notification)); d = n.deliveries[0]
    assert (d.status, d.attempts) == (S.FAILED, 3) and n.status == S.FAILED
    assert d.last_error.startswith("max attempts exceeded") and n.last_error == d.last_error
    assert run(db, s, t + timedelta(days=1))["delivered"] == 0 and s["email"].sent == []


def test_permanent_failure_is_not_retried(db):
    record_result(db, add_watch(db), match(NOTES), T)
    s = senders(); s["email"].fail_next = [SendResult(False, False, "provider rejected request (400)")]
    assert run(db, s)["failed"] == 1 and db.scalar(select(D)).attempts == 1


def test_one_channel_failing_does_not_block_the_other(db):
    record_result(db, add_watch(db, Plan.FAMILY), match(NOTES), T)
    s = senders(); s["sms"].fail_next = [SendResult(False, False, "provider rejected request (400)")]
    out = run(db, s)
    assert out["delivered"] == 1 and out["failed"] == 1
    n = db.scalar(select(Notification))
    assert n.status == S.DELIVERED and sorted(d.status.value for d in n.deliveries) == ["delivered", "failed"]


def test_sender_exception_is_retried_and_message_not_stored(db):
    record_result(db, add_watch(db), match(NOTES), T)

    class Boom:
        channel, simulated = "email", True
        def send(self, m): raise RuntimeError(f"leak {m.to}")

    run(db, {"email": Boom(), "sms": MockSender("sms")})
    d = db.scalar(select(D))
    assert d.last_error == "sender error: RuntimeError" and "example.test" not in d.last_error


def test_claimed_delivery_is_not_taken_twice(db):
    record_result(db, add_watch(db), match(NOTES), T)
    s1, s2 = senders(), senders()
    run(db, s1, claim_seconds=120)
    d = db.scalar(select(D)); d.status, d.delivered_at = S.PENDING, None; d.attempts = 0  # pretend send never committed
    d.next_attempt_at = T + timedelta(seconds=120); db.commit()
    assert run(db, s2, T + timedelta(seconds=10))["delivered"] == 0           # claim still valid
    assert run(db, s2, T + timedelta(seconds=121))["delivered"] == 1          # claim expired: resend


def test_backoff_math():
    assert [backoff_seconds(a, 60, 3600) for a in (1, 2, 3, 10)] == [60, 120, 240, 3600]


# --- templates / adapters -----------------------------------------------------------------

def test_real_provider_email_has_attribution_and_no_simulated_notice():
    subject, body = render_email("X", "alex@example.test", ["Passwords"], recommend(["Passwords"]), provider="hibp", simulated=False)
    assert "Have I Been Pwned" in body and "CC BY 4.0" in body and "SIMULATED" not in subject + body
    assert "does not show that your data was misused" in body
    assert "SIMULATED" not in render_sms("X", "alex@example.test", simulated=False)


def _http(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_sendgrid_request_and_status_mapping():
    seen = {}

    def h(r):
        seen["r"] = r; return httpx.Response(202)

    sg = SendGridSender("SG.secret", "from@example.test", _http(h))
    res = sg.send(Message("email", "owner@example.test", "hello", "k", "Subj"))
    r = seen["r"]
    assert res.ok and r.headers["authorization"] == "Bearer SG.secret" and b"owner@example.test" in r.content
    assert "SG.secret" not in repr(sg)
    for status, retry in ((429, True), (503, True), (400, False), (401, False)):
        out = SendGridSender("k", "f@x.test", _http(lambda r, s=status: httpx.Response(s, text="body with owner@example.test"))).send(
            Message("email", "owner@example.test", "b", "k", "s"))
        assert (out.ok, out.retryable) == (False, retry) and "example.test" not in out.error


def test_twilio_request_and_transport_errors():
    seen = {}

    def h(r):
        seen["r"] = r; return httpx.Response(201)

    tw = TwilioSender("AC1", "tw-secret-9", "+15550000", _http(h))
    assert tw.send(Message("sms", "+15550100", "hi", "k")).ok and "AC1" in str(seen["r"].url) and "tw-secret-9" not in repr(tw)

    def boom(r):
        raise httpx.ConnectError(f"cannot reach {r.url}", request=r)

    out = TwilioSender("AC1", "tok", "+1", _http(boom)).send(Message("sms", "+15550100", "hi", "k"))
    assert out.retryable and out.error == "transport error"


def test_build_senders_defaults_to_mock_and_never_silently_falls_back():
    from backend.app.core.config import Settings
    base = dict(_env_file=None)
    s = build_senders(Settings(**base))
    assert s["email"].simulated and s["sms"].simulated
    with pytest.raises(ValueError):
        build_senders(Settings(email_provider="sendgrid", **base))
    with pytest.raises(ValueError):
        build_senders(Settings(sms_provider="twilio", **base))
    assert not build_senders(Settings(email_provider="sendgrid", sendgrid_api_key="k", **base))["email"].simulated


def test_mock_route_scan_returns_recommendations():
    from fastapi.testclient import TestClient
    from backend.app.main import create_app

    with TestClient(create_app()) as c:
        c.post("/api/v1/plan/switch", json={"plan": "family"})
        c.post("/api/v1/watches/a1/scan")
        items = c.get("/api/v1/exposures").json()["items"]
        assert items and "Passwords" in items[0]["data_classes"]
        assert any("Change affected passwords" in x for x in items[0]["recommendations"])
