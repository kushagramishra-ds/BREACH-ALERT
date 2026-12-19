"""Authentication hardening: server-side sessions, lockouts, password reset, cookie flags."""

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

os.environ.setdefault("BREACHALERT_ENCRYPTION_KEY", "-CAuIGuGJjbpKszBMsHFtA_27b2drvGBtI_FRv4yIcw=")
os.environ.setdefault("BREACHALERT_HMAC_KEY", "test_hmac_key_32_chars_minimum!")
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import fakeredis
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.api.deps import get_db
from backend.app.core import config, throttle
from backend.app.core.security import email_digest
from backend.app.db.base import Base
from backend.app.db.models import AuthSession, AuthThrottle, PasswordResetToken, User
from backend.app.main import create_app
from backend.app.services import sessions

PW, NEW_PW = "correct-horse-battery-1", "another-long-passphrase-2"
EMAIL = "owner@example.test"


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


def settings_env(monkeypatch, **kv):
    for k, v in kv.items():
        monkeypatch.setenv(f"BREACHALERT_{k}", v)
    config.get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _reset_settings():
    yield
    config.get_settings.cache_clear()


def register(app, email=EMAIL):
    c = TestClient(app)
    r = c.post("/api/v1/auth/register", json={"email": email, "password": PW})
    assert r.status_code == 202
    assert c.post("/api/v1/auth/verify-email", json={"token": r.json()["dev_verification_token"], "password": PW}).status_code == 204
    assert c.post("/api/v1/auth/login", json={"email": email, "password": PW}).status_code == 200
    return c


def mark_verified(Session, email):
    with Session() as db:
        u = db.scalar(select(User).where(User.email_digest == email_digest(email)))
        u.email_verified_at = datetime.now(timezone.utc)
        db.commit()


def login(app, email=EMAIL, password=PW, **kw):
    c = TestClient(app)
    return c, c.post("/api/v1/auth/login", json={"email": email, "password": password}, **kw)


def h(c):
    return {"X-CSRF-Token": c.cookies.get("ba_csrf")}


def copy_cookies(c):
    d = TestClient(c.app)
    for k, v in c.cookies.items():
        d.cookies.set(k, v)
    return d


# --- server-side sessions / logout -----------------------------------------------------

def test_logout_kills_a_copied_cookie_immediately(env):
    app, _ = env
    c = register(app)
    thief = copy_cookies(c)
    assert thief.get("/api/v1/auth/me").status_code == 200
    assert c.post("/api/v1/auth/logout", headers=h(c)).status_code == 204
    assert c.get("/api/v1/auth/me").status_code == 401
    assert thief.get("/api/v1/auth/me").status_code == 401       # the stolen copy is dead too


def test_logout_clears_both_cookies(env):
    c = register(env[0])
    r = c.post("/api/v1/auth/logout", headers=h(c))
    cleared = " ".join(r.headers.get_list("set-cookie")).lower()
    assert "ba_session=" in cleared and "ba_csrf=" in cleared and ("max-age=0" in cleared or "expires=" in cleared)


def test_logout_all_signs_out_every_device(env):
    app, _ = env
    a = register(app)
    _, r = login(app)
    b = _
    assert r.status_code == 200 and b.get("/api/v1/auth/me").status_code == 200
    assert a.post("/api/v1/auth/logout-all", headers=h(a)).status_code == 204
    assert a.get("/api/v1/auth/me").status_code == 401 and b.get("/api/v1/auth/me").status_code == 401


def test_every_login_gets_a_fresh_token_and_only_a_digest_is_stored(env):
    app, Session = env
    a = register(app)
    b, _ = login(app)
    t1, t2 = a.cookies.get("ba_session"), b.cookies.get("ba_session")
    assert t1 != t2 and len(t1) >= 40
    with Session() as db:
        rows = db.scalars(select(AuthSession)).all()
        assert len(rows) == 2 and all(r.id not in (t1, t2) and t1 not in r.id and len(r.id) == 64 for r in rows)


def test_session_absolute_expiry_idle_timeout_and_revocation(env):
    app, Session = env
    register(app)
    now = datetime.now(timezone.utc)
    with Session() as db:
        uid = db.scalar(select(User.id))
        tok = sessions.create_session(db, uid, now)
        assert sessions.validate(db, tok, now + timedelta(minutes=5))                       # fine
        assert sessions.validate(db, tok, now + timedelta(minutes=5) + timedelta(hours=2, seconds=5)) is None   # idle > 2 h
        tok2 = sessions.create_session(db, uid, now)
        t = now
        for _ in range(11):                                                                  # active every hour keeps it alive...
            t += timedelta(hours=1)
            assert sessions.validate(db, tok2, t)
        assert sessions.validate(db, tok2, now + timedelta(hours=12, seconds=1)) is None     # ...until the absolute 12 h limit
        tok3 = sessions.create_session(db, uid, now)
        sid = sessions.validate(db, tok3, now).id
        sessions.revoke(db, sid)
        assert sessions.validate(db, tok3, now) is None
        assert sessions.validate(db, "", now) is None and sessions.validate(db, "x" * 500, now) is None
        assert sessions.validate(db, "not-a-real-token", now) is None


def test_expired_session_cookie_is_rejected_over_http(env, monkeypatch):
    app, Session = env
    c = register(app)
    with Session() as db:
        db.query(AuthSession).update({"expires_at": datetime.now(timezone.utc) - timedelta(seconds=1)})
        db.commit()
    assert c.get("/api/v1/auth/me").status_code == 401


def test_change_password_revokes_other_sessions_but_not_current(env):
    app, _ = env
    a = register(app)
    b, _r = login(app)
    assert a.post("/api/v1/auth/password", json={"current_password": "wrong-password-1", "new_password": NEW_PW}, headers=h(a)).status_code == 403
    assert a.post("/api/v1/auth/password", json={"current_password": PW, "new_password": NEW_PW}, headers=h(a)).status_code == 204
    assert a.get("/api/v1/auth/me").status_code == 200 and b.get("/api/v1/auth/me").status_code == 401
    assert login(app, password=PW)[1].status_code == 401 and login(app, password=NEW_PW)[1].status_code == 200


def test_account_deletion_removes_sessions_and_tokens(env):
    app, Session = env
    c = register(app)
    TestClient(app).post("/api/v1/auth/password-reset/request", json={"email": EMAIL})
    assert c.delete("/api/v1/account", headers=h(c)).status_code == 204
    with Session() as db:
        assert db.scalar(select(func.count()).select_from(AuthSession)) == 0
        assert db.scalar(select(func.count()).select_from(PasswordResetToken)) == 0


# --- login rate limiting ------------------------------------------------------------------

def test_five_failures_lock_the_account_even_for_the_right_password(env):
    app, _ = env
    register(app)
    for i in range(5):
        r = login(app, password="wrong-password-1")[1]
        assert r.status_code == 401, i
    locked = login(app, password="wrong-password-1")[1]
    assert locked.status_code == 429 and int(locked.headers["retry-after"]) > 800
    right = login(app, password=PW)[1]
    assert right.status_code == 429                                   # locked means locked
    assert right.json()["detail"] == locked.json()["detail"] and right.json()["error_type"] == "rate-limited"


def test_unknown_accounts_are_throttled_identically_no_enumeration(env):
    app, _ = env
    register(app)
    known = [login(app, EMAIL, "wrong-password-1")[1].status_code for _ in range(6)]
    unknown = [login(app, "ghost@example.test", "wrong-password-1")[1].status_code for _ in range(6)]
    assert known == unknown == [401] * 5 + [429]
    a = login(app, EMAIL, "wrong-password-1")[1].json()
    b = login(app, "ghost@example.test", "wrong-password-1")[1].json()
    assert a["detail"] == b["detail"]


def test_email_case_does_not_bypass_lockout(env):
    app, _ = env
    register(app)
    for e in ("OWNER@example.test", "Owner@Example.test", EMAIL, " owner@example.test ", "oWnEr@example.test"):
        login(app, e, "wrong-password-1")
    assert login(app, "OWNER@EXAMPLE.TEST", PW)[1].status_code == 429


def test_successful_login_resets_the_failure_counter(env):
    app, Session = env
    register(app)
    for _ in range(4):
        login(app, password="wrong-password-1")
    assert login(app, password=PW)[1].status_code == 200
    for _ in range(4):
        assert login(app, password="wrong-password-1")[1].status_code == 401   # fresh count, not locked
    with Session() as db:
        assert db.scalar(select(func.count()).select_from(AuthThrottle)) >= 1


def test_ip_limit_stops_password_spraying_across_accounts(env):
    app, _ = env
    codes = [login(app, f"user{i}@example.test", "wrong-password-1")[1].status_code for i in range(22)]
    assert codes[:20] == [401] * 20 and codes[20:] == [429, 429]


def test_x_forwarded_for_cannot_be_spoofed_by_default(env, monkeypatch):
    settings_env(monkeypatch, TRUSTED_PROXY_HOPS="0")
    app, _ = env
    for i in range(20):
        login(app, f"user{i}@example.test", "wrong-password-1", headers={"X-Forwarded-For": f"10.0.0.{i}"})
    assert login(app, "fresh@example.test", "x" * 12, headers={"X-Forwarded-For": "203.0.113.9"})[1].status_code == 429


def test_x_forwarded_for_honoured_only_for_trusted_hops(env, monkeypatch):
    settings_env(monkeypatch, TRUSTED_PROXY_HOPS="1")
    app, _ = env
    for i in range(20):  # attacker behind the proxy: proxy appends the true address last
        login(app, f"user{i}@example.test", "wrong-password-1", headers={"X-Forwarded-For": f"spoofed{i}, 198.51.100.7"})
    assert login(app, "x@example.test", "x" * 12, headers={"X-Forwarded-For": "198.51.100.7"})[1].status_code == 429
    assert login(app, "x@example.test", "x" * 12, headers={"X-Forwarded-For": "198.51.100.8"})[1].status_code == 401


def test_lockouts_expire_and_escalate(env):
    _, Session = env
    t0 = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
    pol = throttle.LOGIN_ACCOUNT
    with Session() as db:
        for _ in range(5):
            throttle.record_failure(db, "k", pol, t0)
        assert throttle.retry_after(db, "k", t0) == 901
        assert throttle.retry_after(db, "k", t0 + timedelta(seconds=899)) > 0
        assert throttle.retry_after(db, "k", t0 + timedelta(seconds=901)) == 0           # first lock: 15 min
        t1 = t0 + timedelta(hours=1)
        for _ in range(5):
            throttle.record_failure(db, "k", pol, t1)
        assert 1790 < throttle.retry_after(db, "k", t1) <= 1801                            # second lock doubles: 30 min
        t2 = t1 + timedelta(days=3)                                                         # long quiet period forgets lockouts
        for _ in range(5):
            throttle.record_failure(db, "k", pol, t2)
        assert throttle.retry_after(db, "k", t2) == 901
        throttle.reset(db, "k")
        assert throttle.retry_after(db, "k", t2) == 0


def test_failures_outside_the_window_do_not_accumulate(env):
    _, Session = env
    t0 = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
    with Session() as db:
        for i in range(10):
            throttle.record_failure(db, "slow", throttle.LOGIN_ACCOUNT, t0 + timedelta(minutes=16 * i))
        assert throttle.retry_after(db, "slow", t0 + timedelta(minutes=16 * 9)) == 0


def test_throttle_rows_hold_no_email_or_ip(env):
    app, Session = env
    login(app, EMAIL, "wrong-password-1")
    with Session() as db:
        keys = db.scalars(select(AuthThrottle.key)).all()
    assert keys and all("example" not in k and "owner" not in k and "testclient" not in k and "127.0.0.1" not in k for k in keys)


def test_unknown_user_login_still_does_a_password_hash(env, monkeypatch):
    from backend.app.services import auth as auth_svc

    calls = []
    real = auth_svc.verify_password
    monkeypatch.setattr(auth_svc, "verify_password", lambda pw, hashed: calls.append(1) or real(pw, hashed))
    login(env[0], "ghost@example.test", "wrong-password-1")
    assert calls == [1]    # same Argon2 work as for a real account, so timing does not reveal existence


# --- password reset -------------------------------------------------------------------------

def request_reset(app, email=EMAIL):
    c = TestClient(app)
    return c, c.post("/api/v1/auth/password-reset/request", json={"email": email})


def confirm(c, token, pw=NEW_PW):
    return c.post("/api/v1/auth/password-reset/confirm", json={"token": token, "new_password": pw})


def test_reset_request_looks_identical_for_known_and_unknown(env):
    app, _ = env
    register(app)
    _, known = request_reset(app)
    _, unknown = request_reset(app, "ghost@example.test")
    assert known.status_code == unknown.status_code == 202
    assert set(known.json()) == set(unknown.json()) == {"accepted", "dev_reset_token"}
    resets = [m for m in app.state.senders["email"].sent if m.subject.startswith("Reset")]
    assert len(resets) == 1                                      # mail only goes to the real account


def test_reset_flow_end_to_end_and_token_is_single_use(env):
    app, Session = env
    old = register(app)
    c, r = request_reset(app)
    token = r.json()["dev_reset_token"]
    mail = app.state.senders["email"].sent[-1]
    assert mail.to == EMAIL and token in mail.body and "30 minutes" in mail.body
    with Session() as db:   # token is stored only as a digest
        row = db.scalar(select(PasswordResetToken))
        assert token not in row.token_hash and len(row.token_hash) == 64 and token not in str(row.__dict__)
    assert confirm(c, token).status_code == 204
    assert login(app, password=NEW_PW)[1].status_code == 200 and login(app, password=PW)[1].status_code == 401
    assert old.get("/api/v1/auth/me").status_code == 401        # every session signed out by the reset
    assert confirm(c, token, "yet-another-passphrase-3").status_code == 400   # single use
    assert any("password was just changed" in m.body for m in app.state.senders["email"].sent)


def test_reset_token_expires(env):
    app, Session = env
    register(app)
    c, r = request_reset(app)
    with Session() as db:
        db.query(PasswordResetToken).update({"expires_at": datetime.now(timezone.utc) - timedelta(seconds=1)})
        db.commit()
    bad = confirm(c, r.json()["dev_reset_token"])
    assert bad.status_code == 400 and bad.json()["error_type"] == "invalid-token"
    assert login(app, password=PW)[1].status_code == 200        # password unchanged


def test_new_reset_request_voids_the_previous_token(env):
    app, _ = env
    register(app)
    c, first = request_reset(app)
    _, second = request_reset(app)
    assert confirm(c, first.json()["dev_reset_token"]).status_code == 400
    assert confirm(c, second.json()["dev_reset_token"]).status_code == 204


def test_reset_token_cannot_be_replayed_in_parallel(env):
    app, Session = env
    register(app)
    c, r = request_reset(app)
    from backend.app.services.password_reset import confirm_reset
    token = r.json()["dev_reset_token"]
    with Session() as d1, Session() as d2:
        assert confirm_reset(d1, token, NEW_PW) is not None
        assert confirm_reset(d2, token, "yet-another-passphrase-3") is None


def test_reset_confirm_validates_password_and_rejects_garbage(env):
    app, _ = env
    register(app)
    c, r = request_reset(app)
    t = r.json()["dev_reset_token"]
    assert confirm(c, t, "short").status_code == 422
    assert confirm(c, "x" * 40).status_code == 400 and confirm(c, "short").status_code == 422
    assert confirm(c, t).status_code == 204          # the valid token still works after failed attempts


def test_reset_guessing_is_rate_limited_per_ip(env):
    app, _ = env
    c = TestClient(app)
    codes = [confirm(c, f"{i:0>40}").status_code for i in range(12)]
    assert codes[:10] == [400] * 10 and codes[10:] == [429, 429]


def test_reset_requests_are_rate_limited_per_account(env):
    app, _ = env
    register(app)
    codes = [request_reset(app)[1].status_code for _ in range(5)]
    assert codes == [202, 202, 202, 429, 429]


def test_reset_token_not_echoed_in_production(env, monkeypatch):
    settings_env(monkeypatch, ENV="production")
    app, _ = env
    app.state.senders = None
    c = TestClient(app)
    assert c.post("/api/v1/auth/password-reset/request", json={"email": EMAIL}).json()["dev_reset_token"] is None


# --- cookies --------------------------------------------------------------------------------------

def cookie_headers(resp):
    return {h.split("=", 1)[0]: h for h in resp.headers.get_list("set-cookie")}


def test_development_cookie_flags(env):
    app, _ = env
    register(app)
    r = TestClient(app).post("/api/v1/auth/login", json={"email": EMAIL, "password": PW})
    ck = cookie_headers(r)
    s, csrf = ck["ba_session"].lower(), ck["ba_csrf"].lower()
    assert "httponly" in s and "samesite=lax" in s and "path=/" in s and "max-age=43200" in s and "secure" not in s
    assert "httponly" not in csrf and "samesite=lax" in csrf   # JS must read the CSRF value


def test_production_cookies_are_secure_and_host_prefixed(env, monkeypatch):
    settings_env(monkeypatch, ENV="production")
    app, _ = env
    c = TestClient(app, base_url="https://testserver")
    assert c.post("/api/v1/auth/register", json={"email": EMAIL, "password": PW}).status_code == 202
    mark_verified(env[1], EMAIL)  # production never echoes tokens
    r = c.post("/api/v1/auth/login", json={"email": EMAIL, "password": PW})
    assert r.status_code == 200
    ck = cookie_headers(r)
    s, csrf = ck["__Host-ba_session"].lower(), ck["ba_csrf"].lower()
    assert "secure" in s and "httponly" in s and "samesite=lax" in s and "domain=" not in s and "path=/" in s
    assert "secure" in csrf


def test_csrf_token_rotates_on_each_login(env):
    app, _ = env
    a = register(app)
    b, _r = login(app)
    assert a.cookies.get("ba_csrf") != b.cookies.get("ba_csrf")


def test_session_cookie_cannot_be_used_without_csrf_header(env):
    c = register(env[0])
    assert c.post("/api/v1/auth/logout-all").status_code == 403
    assert c.get("/api/v1/auth/me").status_code == 200       # still signed in: the forged request did nothing
