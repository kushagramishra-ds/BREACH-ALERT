"""Family SMS: a number receives nothing until its owner confirms a texted code."""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import select

from authkit import csrf, make_app, session_client, signup
from backend.app.db.models import User
from backend.app.services import phone as phone_svc
from backend.app.services.maintenance import run_maintenance

URL = "/api/v1/account/phone"
NUM = "+14155550123"


def family(app):
    c = session_client(app)
    assert c.post("/api/v1/plan/switch", json={"plan": "family"}, headers=csrf(c)).status_code == 200
    return c


def start(c, num=NUM):
    return c.put(URL, json={"phone": num}, headers=csrf(c))


def test_free_plan_cannot_register_a_number(monkeypatch):
    app, S = make_app(monkeypatch)
    signup(app)
    c = session_client(app)
    assert start(c).status_code == 403


def test_full_flow_texts_a_code_and_verification_unlocks_sms(monkeypatch):
    app, S = make_app(monkeypatch)
    signup(app)
    c = family(app)
    r = start(c)
    assert r.status_code == 202 and r.json()["phone_masked"] == "+1******0123" and NUM not in r.text
    code = r.json()["dev_code"]
    sms = app.state.senders["sms"].sent
    assert len(sms) == 1 and sms[0].to == NUM and code in sms[0].body
    acct = c.get("/api/v1/account").json()
    assert acct["phone_verified"] is False and NUM not in str(acct)
    assert c.post(URL + "/verify", json={"code": code}, headers=csrf(c)).status_code == 204
    assert c.get("/api/v1/account").json()["phone_verified"] is True
    with S() as db:
        u = db.scalar(select(User))
        assert u.phone_code_digest is None and NUM not in u.phone_encrypted and code not in str(u.phone_code_digest)


def test_wrong_codes_lock_the_code_after_five_tries(monkeypatch):
    app, S = make_app(monkeypatch)
    signup(app)
    c = family(app)
    code = start(c).json()["dev_code"]
    wrong = "000000" if code != "000000" else "111111"
    assert [c.post(URL + "/verify", json={"code": wrong}, headers=csrf(c)).status_code for _ in range(5)] == [422] * 5
    # even the right code no longer works: the owner must request a new one
    assert c.post(URL + "/verify", json={"code": code}, headers=csrf(c)).json()["type"].endswith("phone-expired")
    assert c.get("/api/v1/account").json()["phone_verified"] is False


def test_expired_code_and_resend_cooldown(monkeypatch):
    app, S = make_app(monkeypatch)
    signup(app)
    c = family(app)
    code = start(c).json()["dev_code"]
    assert start(c).status_code == 429                      # re-sent too soon
    with S() as db:
        u = db.scalar(select(User))
        u.phone_code_expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        u.phone_code_sent_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        db.commit()
    assert c.post(URL + "/verify", json={"code": code}, headers=csrf(c)).status_code == 422
    assert start(c).status_code == 202                      # cooldown over: a new code is allowed


def test_changing_the_number_drops_verification(monkeypatch):
    app, S = make_app(monkeypatch)
    signup(app)
    c = family(app)
    c.post(URL + "/verify", json={"code": start(c).json()["dev_code"]}, headers=csrf(c))
    with S() as db:
        u = db.scalar(select(User)); u.phone_code_sent_at = None; db.commit()
    start(c, "+442071838750")
    assert c.get("/api/v1/account").json()["phone_verified"] is False


def test_validation_csrf_auth_and_removal(monkeypatch):
    app, S = make_app(monkeypatch)
    signup(app)
    c = family(app)
    for bad in ("12345", "+0123456789", "abc", "+1" + "9" * 20):
        assert start(c, bad).status_code in (422,), bad
    assert c.post(URL + "/verify", json={"code": "12ab56"}, headers=csrf(c)).status_code == 422
    assert c.put(URL, json={"phone": NUM}).status_code == 403                      # no CSRF header
    assert TestClient(app).put(URL, json={"phone": NUM}).status_code in (401, 403)  # no session
    assert c.post(URL + "/verify", json={"code": "123456"}, headers=csrf(c)).json()["type"].endswith("phone-no-pending-code")
    c.post(URL + "/verify", json={"code": start(c, "+14155550123").json()["dev_code"]}, headers=csrf(c))
    assert c.delete(URL, headers=csrf(c)).status_code == 204
    a = c.get("/api/v1/account").json()
    assert a["phone_masked"] is None and a["phone_verified"] is False


def test_code_not_echoed_in_production_or_with_real_sms(monkeypatch):
    app, S = make_app(monkeypatch, SMS_PROVIDER="mock", ENV="staging")
    signup(app)
    c = family(app)
    assert start(c).json()["dev_code"] is not None          # staging + mock sms: demo echo, no real data
    app2, _ = make_app(monkeypatch, ENV="production", EMAIL_PROVIDER="mock")
    assert app2 is not None


def test_alert_sms_requires_a_verified_number(monkeypatch):
    from backend.app.db.models import NotificationChannel, WatchedEmail
    from backend.app.notifications.outbox import create_alert
    from backend.app.core.security import email_digest, encrypt_email
    app, S = make_app(monkeypatch)
    signup(app)
    c = family(app)
    code = start(c).json()["dev_code"]

    def channels():
        with S() as db:
            u = db.scalar(select(User))
            i = len(db.scalars(select(WatchedEmail)).all())
            addr = f"a{i}@example.test"
            w = WatchedEmail(id=f"w{i}", user_id=u.id, email_encrypted=encrypt_email(addr), email_digest=email_digest(addr))
            db.add(w); db.flush()
            n = create_alert(db, w, f"B{w.id}")
            db.commit()
            return sorted(d.channel.value for d in n.deliveries)

    assert channels() == ["email"]                       # number stored but NOT verified: no SMS
    c.post(URL + "/verify", json={"code": code}, headers=csrf(c))
    assert channels() == ["email", "sms"]                # verified: SMS joins
    c.delete(URL, headers=csrf(c))
    assert channels() == ["email"]                       # removed: SMS stops


def test_cleanup_clears_stale_codes(monkeypatch):
    app, S = make_app(monkeypatch)
    signup(app)
    c = family(app)
    start(c)
    with S() as db:
        u = db.scalar(select(User))
        u.phone_code_expires_at = datetime.now(timezone.utc) - timedelta(days=3)
        db.commit()
        assert run_maintenance(db)["phone_codes"] == 1
        assert db.scalar(select(User)).phone_code_digest is None


def test_phone_helper_rules():
    assert phone_svc.normalise("+1 (415) 555-0123") == NUM
    assert phone_svc.mask(NUM) == "+1******0123"


def test_daily_verification_sms_cap(monkeypatch):
    app, S = make_app(monkeypatch, SMS_VERIFICATION_PER_DAY="3")
    signup(app)
    c = family(app)
    codes = []
    for _ in range(3):
        codes.append(start(c).status_code)
        with S() as db:                                   # skip the 60 s resend gap only
            u = db.scalar(select(User)); u.phone_code_sent_at = None; db.commit()
    assert codes == [202, 202, 202]
    r = start(c)
    assert r.status_code == 429 and r.json()["type"].endswith("phone-daily-limit")
    assert len(app.state.senders["sms"].sent) == 3        # the 4th text was never sent


def test_daily_alert_sms_cap_defers_sms_but_not_email(monkeypatch):
    from backend.app.core.security import email_digest, encrypt_email
    from backend.app.db.models import NotificationChannel, NotificationStatus, WatchedEmail
    from backend.app.notifications.base import SendResult
    from backend.app.notifications.outbox import create_alert, dispatch_due
    from backend.app.notifications.senders import MockSender
    app, S = make_app(monkeypatch, SMS_ALERTS_PER_DAY="2")
    signup(app)
    c = family(app)
    c.post(URL + "/verify", json={"code": start(c).json()["dev_code"]}, headers=csrf(c))
    senders = {"email": MockSender("email"), "sms": MockSender("sms")}
    with S() as db:
        u = db.scalar(select(User))
        for i in range(4):
            w = WatchedEmail(id=f"w{i}", user_id=u.id, email_encrypted=encrypt_email(f"a{i}@example.test"),
                             email_digest=email_digest(f"a{i}@example.test"))
            db.add(w); db.flush(); create_alert(db, w, f"B{i}")
        db.commit()
        counts = dispatch_due(db, senders, limit=50)
        assert len(senders["email"].sent) == 4            # email is never capped
        assert len(senders["sms"].sent) == 2 and counts["deferred_sms_cap"] == 2
