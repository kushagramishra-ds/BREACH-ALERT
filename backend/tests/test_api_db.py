"""Database-backed API: auth, CSRF, ownership, watches, verification, scans, consent, exposures."""

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

os.environ.setdefault("BREACHALERT_ENCRYPTION_KEY", "-CAuIGuGJjbpKszBMsHFtA_27b2drvGBtI_FRv4yIcw=")
os.environ.setdefault("BREACHALERT_HMAC_KEY", "test_hmac_key_32_chars_minimum!")
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import fakeredis
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.api.deps import get_db
from backend.app.core import config
from backend.app.db.base import Base
from backend.app.db.models import WatchedEmail
from backend.app.main import create_app
from backend.app.providers.base import LookupOutcome as O, LookupResult, NormalizedBreach
from backend.app.services.scan_results import record_result

PW = "correct-horse-battery-1"
NOTES = NormalizedBreach("FictionalNotes", "2026-02-01", "2026-03-01", ("Email addresses", "Passwords"))


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("BREACHALERT_THROTTLE_BACKEND", "database")  # Redis limiter has its own tests
    config.get_settings.cache_clear()
    eng = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(eng)
    Session = sessionmaker(bind=eng)
    app = create_app()

    def _db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _db
    app.state.redis = fakeredis.FakeRedis(decode_responses=True)
    return app, Session


def new_client(app, email="owner@example.test"):
    c = TestClient(app)
    r = c.post("/api/v1/auth/register", json={"email": email, "password": PW})
    assert r.status_code == 202, r.text
    assert c.post("/api/v1/auth/verify-email", json={"token": r.json()["dev_verification_token"], "password": PW}).status_code == 204
    assert c.post("/api/v1/auth/login", json={"email": email, "password": PW}).status_code == 200
    return c


def h(c):
    return {"X-CSRF-Token": c.cookies.get("ba_csrf")}


@pytest.fixture
def client(env):
    return new_client(env[0])


def add_watch(c, email="alex@example.test"):
    r = c.post("/api/v1/watches", json={"email": email}, headers=h(c))
    assert r.status_code == 201, r.text
    return r.json()["id"]


def verify(c, wid):
    tok = c.post(f"/api/v1/watches/{wid}/resend-verification", headers=h(c)).json()["dev_verification_token"]
    assert c.post(f"/api/v1/watches/{wid}/verify", json={"token": tok}, headers=h(c)).status_code == 200


# --- auth / session / CSRF ----------------------------------------------------------

def test_login_sets_httponly_session_and_readable_csrf_cookie(env):
    new_client(env[0], "a@example.test")
    c = TestClient(env[0])
    r = c.post("/api/v1/auth/login", json={"email": "a@example.test", "password": PW})
    assert r.status_code == 200 and r.json()["user"]["plan"] == "free"
    cookies = r.headers.get_list("set-cookie")
    sess_c = next(x for x in cookies if x.startswith("ba_session="))
    csrf_c = next(x for x in cookies if x.startswith("ba_csrf="))
    assert "httponly" in sess_c.lower() and "samesite=lax" in sess_c.lower() and "httponly" not in csrf_c.lower()
    assert c.get("/api/v1/auth/me").json()["email"] == "a@example.test"


def test_register_validation(env):
    c = TestClient(env[0])
    assert c.post("/api/v1/auth/register", json={"email": "a@example.test", "password": "short"}).status_code == 422
    assert c.post("/api/v1/auth/register", json={"email": "not-an-email", "password": PW}).status_code == 422
    r = c.post("/api/v1/auth/register", json={"email": "a@example.test", "password": PW})
    assert r.status_code == 202 and "set-cookie" not in r.headers   # no session until the address is confirmed


def test_login_failures_are_indistinguishable_and_logout_ends_session(env):
    new_client(env[0], "a@example.test")
    c = TestClient(env[0])
    bad_pw = c.post("/api/v1/auth/login", json={"email": "a@example.test", "password": "wrong-password-1"})
    no_user = c.post("/api/v1/auth/login", json={"email": "z@example.test", "password": "wrong-password-1"})
    assert bad_pw.status_code == no_user.status_code == 401 and bad_pw.json()["detail"] == no_user.json()["detail"]
    assert c.post("/api/v1/auth/login", json={"email": "a@example.test", "password": PW}).status_code == 200
    assert c.post("/api/v1/auth/logout", headers=h(c)).status_code == 204
    assert c.get("/api/v1/auth/me").status_code == 401


def test_unauthenticated_and_forged_sessions_are_rejected(env):
    c = TestClient(env[0])
    for path in ("/watches", "/account", "/exposures", "/notifications", "/dashboard/summary"):
        assert c.get("/api/v1" + path).status_code == 401
    c.cookies.set("ba_session", "someone.9999999999." + "0" * 64)
    assert c.get("/api/v1/watches").status_code == 401


def test_csrf_required_for_mutations(client):
    r = client.post("/api/v1/watches", json={"email": "alex@example.test"})
    assert r.status_code == 403 and "CSRF" in r.json()["detail"]
    assert client.post("/api/v1/watches", json={"email": "alex@example.test"}, headers={"X-CSRF-Token": "wrong"}).status_code == 403
    assert client.post("/api/v1/watches", json={"email": "alex@example.test"}, headers=h(client)).status_code == 201


# --- watches / ownership -------------------------------------------------------------

def test_watch_create_list_detail_validation_and_limits(client):
    wid = add_watch(client)
    lst = client.get("/api/v1/watches").json()["items"]
    assert lst[0]["email"] == "al***@example.test" and lst[0]["scan_status"] == "never" and lst[0]["verified"] is False
    assert client.get(f"/api/v1/watches/{wid}").json()["email"] == "alex@example.test"
    assert client.post("/api/v1/watches", json={"email": "bad"}, headers=h(client)).status_code == 422
    assert client.post("/api/v1/watches", json={"email": "ALEX@example.test"}, headers=h(client)).status_code == 409
    over = client.post("/api/v1/watches", json={"email": "two@example.test"}, headers=h(client))
    assert over.status_code == 403 and over.json()["error_type"] == "plan-limit-exceeded"
    assert client.post("/api/v1/plan/switch", json={"plan": "family"}, headers=h(client)).json()["plan_entitlements"]["max_watches"] == 5
    assert client.post("/api/v1/watches", json={"email": "two@example.test"}, headers=h(client)).status_code == 201
    assert client.get("/api/v1/account").json()["watch_count"] == 2


def test_users_cannot_touch_each_others_resources(env):
    a, b = new_client(env[0], "a@example.test"), new_client(env[0], "b@example.test")
    wid = add_watch(a)
    assert b.get("/api/v1/watches").json()["items"] == []
    for method, path, body in (("get", f"/watches/{wid}", None), ("delete", f"/watches/{wid}", None),
                               ("post", f"/watches/{wid}/scan", None), ("get", f"/watches/{wid}/scans", None),
                               ("post", f"/watches/{wid}/resend-verification", None),
                               ("post", f"/watches/{wid}/verify", {"token": "x" * 12})):
        r = getattr(b, method)("/api/v1" + path, headers=h(b), **({"json": body} if body else {}))
        assert r.status_code == 404, (method, path, r.status_code)
    assert a.get(f"/api/v1/watches/{wid}").status_code == 200  # untouched


def test_delete_watch_and_account(env):
    app, Session = env
    c = new_client(app)
    wid = add_watch(c)
    assert c.delete(f"/api/v1/watches/{wid}", headers=h(c)).status_code == 204
    assert c.get(f"/api/v1/watches/{wid}").status_code == 404
    add_watch(c)
    assert c.delete("/api/v1/account", headers=h(c)).status_code == 204
    assert c.get("/api/v1/auth/me").status_code == 401
    with Session() as db:
        assert db.scalar(select(WatchedEmail.id)) is None
    assert TestClient(app).post("/api/v1/auth/login", json={"email": "owner@example.test", "password": PW}).status_code == 401


# --- verification ---------------------------------------------------------------------

def test_verification_flow_and_bad_token(client, env):
    wid = add_watch(client)
    r = client.post(f"/api/v1/watches/{wid}/resend-verification", headers=h(client))
    assert r.status_code == 200 and r.json()["sent"] and r.json()["dev_verification_token"]
    mail = env[0].state.senders["email"].sent[-1]
    assert mail.to == "alex@example.test" and f"watch={wid}" in mail.body and r.json()["dev_verification_token"] in mail.body
    assert client.post(f"/api/v1/watches/{wid}/verify", json={"token": "wrong-token-123"}, headers=h(client)).status_code == 400
    tok = r.json()["dev_verification_token"]
    ok = client.post(f"/api/v1/watches/{wid}/verify", json={"token": tok}, headers=h(client))
    assert ok.status_code == 200 and ok.json()["verified"] is True
    assert client.post(f"/api/v1/watches/{wid}/verify", json={"token": tok}, headers=h(client)).status_code == 400  # single use
    assert client.post(f"/api/v1/watches/{wid}/resend-verification", headers=h(client)).status_code == 409


def test_verification_token_not_echoed_in_production(client, monkeypatch):
    monkeypatch.setenv("BREACHALERT_ENV", "production")
    monkeypatch.setenv("BREACHALERT_COOKIE_SECURE", "false")  # TestClient speaks plain http
    config.get_settings.cache_clear()
    try:
        wid = add_watch(client)
        assert client.post(f"/api/v1/watches/{wid}/resend-verification", headers=h(client)).json()["dev_verification_token"] is None
    finally:
        monkeypatch.undo(); config.get_settings.cache_clear()


# --- scans ------------------------------------------------------------------------------

def test_scan_rules(client, env):
    wid = add_watch(client)
    assert client.post(f"/api/v1/watches/{wid}/scan", headers=h(client)).json()["error_type"] == "verification-required"
    verify(client, wid)
    r = client.post(f"/api/v1/watches/{wid}/scan", headers=h(client))
    assert r.status_code == 202 and r.json()["status"] == "queued"
    dup = client.post(f"/api/v1/watches/{wid}/scan", headers=h(client))
    assert dup.status_code == 409 and dup.json()["error_type"] == "scan-already-queued"
    assert env[0].state.redis.llen("ba:q:ready") == 1


def test_scan_without_redis_is_503_not_silent(env, monkeypatch):
    app, _ = env
    app.state.redis = None
    monkeypatch.setenv("BREACHALERT_REDIS_URL", "")
    config.get_settings.cache_clear()
    try:
        c = new_client(app)
        wid = add_watch(c); verify(c, wid)
        assert c.post(f"/api/v1/watches/{wid}/scan", headers=h(c)).status_code == 503
    finally:
        monkeypatch.undo(); config.get_settings.cache_clear()


def test_hibp_mode_requires_consent_before_scanning(client, monkeypatch):
    wid = add_watch(client); verify(client, wid)
    monkeypatch.setenv("BREACHALERT_PROVIDER_MODE", "hibp")
    config.get_settings.cache_clear()
    try:
        r = client.post(f"/api/v1/watches/{wid}/scan", headers=h(client))
        assert r.status_code == 409 and r.json()["error_type"] == "consent-required"
        client.put("/api/v1/account/consent", json={"hibp_email_sharing": True, "acknowledged_disclosure": True}, headers=h(client))
        assert client.post(f"/api/v1/watches/{wid}/scan", headers=h(client)).status_code == 202
    finally:
        monkeypatch.undo(); config.get_settings.cache_clear()


# --- consent -------------------------------------------------------------------------------

def test_consent_requires_acknowledgement_and_is_reversible(client):
    g = client.get("/api/v1/account/consent").json()
    assert g["hibp_email_sharing"] is False and "full email address" in g["disclosure"] and g["attribution"]["url"] == "https://haveibeenpwned.com"
    no_ack = client.put("/api/v1/account/consent", json={"hibp_email_sharing": True}, headers=h(client))
    assert no_ack.status_code == 422 and client.get("/api/v1/account/consent").json()["hibp_email_sharing"] is False
    on = client.put("/api/v1/account/consent", json={"hibp_email_sharing": True, "acknowledged_disclosure": True}, headers=h(client)).json()
    assert on["hibp_email_sharing"] is True and on["consented_at"]
    off = client.put("/api/v1/account/consent", json={"hibp_email_sharing": False}, headers=h(client)).json()
    assert off["hibp_email_sharing"] is False and off["consented_at"] is None


def test_worker_consent_follows_user_setting(env):
    from backend.app.jobs.job_queue import Job
    from backend.app.db import session as dbs
    from backend.app.services import scan_jobs

    app, Session = env
    c = new_client(app)
    wid = add_watch(c); verify(c, wid)
    import unittest.mock as m
    with m.patch.object(scan_jobs, "_session", Session):
        assert scan_jobs.db_resolve_request(Job("j", wid)).consent_to_share_email is False
        c.put("/api/v1/account/consent", json={"hibp_email_sharing": True, "acknowledged_disclosure": True}, headers=h(c))
        assert scan_jobs.db_resolve_request(Job("j", wid)).consent_to_share_email is True


# --- exposures / notifications / dashboard ----------------------------------------------------

def seeded(env):
    app, Session = env
    c = new_client(app)
    wid = add_watch(c); verify(c, wid)
    with Session() as db:
        record_result(db, wid, LookupResult(O.MATCH, "mock", breaches=(NOTES,), simulated=True), datetime(2026, 12, 20, tzinfo=timezone.utc))
    return c, wid


def test_exposures_recommendations_masking_and_simulated_flag(env):
    c, wid = seeded(env)
    (item,) = c.get("/api/v1/exposures").json()["items"]
    assert item["watch_email"] == "al***@example.test" and item["simulated"] is True and item["provider"] == "mock"
    assert item["data_classes"] == ["Email addresses", "Passwords"] and item["breach_date"] == "2026-02-01"
    assert any("Change affected passwords" in r for r in item["recommendations"])
    assert c.get(f"/api/v1/exposures/{item['id']}").json()["watch_email"] == "alex@example.test"
    assert len(c.get(f"/api/v1/exposures?watch_id={wid}").json()["items"]) == 1
    assert c.get("/api/v1/exposures?watch_id=other").json()["items"] == []
    other = new_client(env[0], "other@example.test")
    assert other.get("/api/v1/exposures").json()["items"] == [] and other.get(f"/api/v1/exposures/{item['id']}").status_code == 404


def test_notifications_and_dashboard_summary(env):
    c, wid = seeded(env)
    (n,) = c.get("/api/v1/notifications").json()["items"]
    assert n["breach_name"] == "FictionalNotes" and n["status"] == "pending" and n["channel"] == "email"
    assert c.get(f"/api/v1/notifications/{n['id']}").status_code == 200
    other = new_client(env[0], "other@example.test")
    assert other.get(f"/api/v1/notifications/{n['id']}").status_code == 404 and other.get("/api/v1/notifications").json()["items"] == []
    s = c.get("/api/v1/dashboard/summary").json()
    assert (s["watches"], s["verified_watches"], s["exposures"], s["pending_notifications"]) == (1, 1, 1, 1)
    assert s["exposures_by_month"] == [{"month": "2026-12", "count": 1}] and s["simulated"] is True
    assert {d["data_class"] for d in s["data_classes"]} == {"Email addresses", "Passwords"} and s["last_scan_at"]
    assert c.get("/api/v1/watches").json()["items"][0]["scan_status"] == "completed"


def test_missing_encryption_key_fails_closed_outside_tests(monkeypatch):
    from backend.app.core import security

    monkeypatch.delenv("BREACHALERT_ENCRYPTION_KEY")
    monkeypatch.delenv("PYTEST_CURRENT_TEST")
    with pytest.raises(RuntimeError):
        security._get_fernet()
