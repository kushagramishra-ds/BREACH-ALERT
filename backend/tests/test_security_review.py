"""Security review pass: generic registration, email verification, Redis throttling, audit trail."""

import os
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

os.environ.setdefault("BREACHALERT_ENCRYPTION_KEY", "-CAuIGuGJjbpKszBMsHFtA_27b2drvGBtI_FRv4yIcw=")
os.environ.setdefault("BREACHALERT_HMAC_KEY", "test_hmac_key_32_chars_minimum!")
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest
import redis as redis_lib
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.api.deps import get_db
from backend.app.core import config, throttle
from backend.app.core.security import email_digest
from backend.app.db.base import Base
from backend.app.db.models import AuditEvent, EmailVerificationToken, User
from backend.app.main import create_app
from backend.app.services import audit, email_verification

PW = "correct-horse-battery-1"
EMAIL = "owner@example.test"
API = "/api/v1/auth"


def make_app(monkeypatch, backend="database", **env_kv):
    monkeypatch.setenv("BREACHALERT_THROTTLE_BACKEND", backend)
    for k, v in env_kv.items():
        monkeypatch.setenv(f"BREACHALERT_{k}", v)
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
    return app, Session


@pytest.fixture(autouse=True)
def _clear_settings():
    yield
    config.get_settings.cache_clear()


@pytest.fixture
def env(monkeypatch):
    return make_app(monkeypatch)


@pytest.fixture
def real_redis():
    url = os.environ.get("BREACHALERT_TEST_REDIS_URL")
    if not url:
        pytest.skip("BREACHALERT_TEST_REDIS_URL not set (real Redis required, no fakes)")
    client = redis_lib.Redis.from_url(url, decode_responses=True)

    def clean():
        for k in client.scan_iter(throttle.PREFIX + "*"):
            client.delete(k)
    clean()
    yield client
    clean()


def reg(app, email=EMAIL, headers=None):
    return TestClient(app).post(f"{API}/register", json={"email": email, "password": PW}, headers=headers or {})


def signup(app, email=EMAIL):
    r = reg(app, email)
    assert TestClient(app).post(f"{API}/verify-email", json={"token": r.json()["dev_verification_token"], "password": PW}).status_code == 204


def login(app, email=EMAIL, pw=PW, headers=None):
    return TestClient(app).post(f"{API}/login", json={"email": email, "password": pw}, headers=headers or {})


def mails(app, subject_prefix=""):
    return [m for m in app.state.senders["email"].sent if m.subject.startswith(subject_prefix)]


# ------------------------------------------------------- registration is generic
def test_registration_answers_identically_for_new_and_existing_addresses(env):
    app, _ = env
    new = reg(app)
    signup_token = new.json()["dev_verification_token"]
    TestClient(app).post(f"{API}/verify-email", json={"token": signup_token, "password": PW})
    existing = reg(app)
    assert new.status_code == existing.status_code == 202
    assert set(new.json()) == set(existing.json()) and "set-cookie" not in new.headers and "set-cookie" not in existing.headers
    # the existing owner is told by email instead
    assert len(mails(app, "You already have")) == 1 and len(mails(app, "Confirm your")) == 1


def test_registration_bodies_are_byte_identical_in_production(monkeypatch):
    app, _ = make_app(monkeypatch, ENV="production")
    a, b = reg(app, "one@example.test"), reg(app, "one@example.test")
    c = reg(app, "two@example.test")
    assert a.content == b.content == c.content == b'{"accepted":true,"dev_verification_token":null}'


def test_reregistering_an_unverified_address_sends_a_fresh_link_and_voids_the_old_one(env):
    app, _ = env
    first, second = reg(app), reg(app)
    c = TestClient(app)
    assert c.post(f"{API}/verify-email", json={"token": first.json()["dev_verification_token"], "password": PW}).status_code == 400
    assert c.post(f"{API}/verify-email", json={"token": second.json()["dev_verification_token"], "password": PW}).status_code == 204


def test_registration_does_not_overwrite_the_existing_password(env):
    app, _ = env
    signup(app)
    TestClient(app).post(f"{API}/register", json={"email": EMAIL, "password": "attacker-chosen-pass-9"})
    assert login(app).status_code == 200 and login(app, pw="attacker-chosen-pass-9").status_code == 401


# ------------------------------------------------------- email verification
def test_login_requires_verified_email_but_wrong_password_reveals_nothing(env):
    app, _ = env
    reg(app)
    assert login(app).status_code == 403 and login(app).json()["error_type"] == "email-not-verified"
    assert login(app, pw="wrong-password-12").status_code == 401  # only the real password learns the state
    assert login(app, "ghost@example.test").status_code == 401


def test_verification_token_is_single_use_and_stored_hashed(env):
    app, Session = env
    token = reg(app).json()["dev_verification_token"]
    with Session() as db:
        stored = db.scalars(select(EmailVerificationToken.token_hash)).all()
        assert token not in stored and all(len(h) == 64 for h in stored)
    c = TestClient(app)
    assert c.post(f"{API}/verify-email", json={"token": token, "password": PW}).status_code == 204
    assert c.post(f"{API}/verify-email", json={"token": token, "password": PW}).status_code == 400
    assert login(app).status_code == 200


def test_pre_registered_password_is_discarded_when_the_owner_confirms(env):
    """Pre-hijacking: an attacker registers the victim's address with their own password; the victim then clicks the
    emailed link. The confirmation must set the password the person at the link chooses, not keep the attacker's."""
    app, _ = env
    attacker = TestClient(app).post(f"{API}/register", json={"email": EMAIL, "password": "attacker-pre-chosen-1"})
    victim = reg(app)   # the victim signs up (or follows a resend); the attacker's link is voided
    assert TestClient(app).post(f"{API}/verify-email", json={"token": attacker.json()["dev_verification_token"], "password": "x" * 12}).status_code == 400
    assert TestClient(app).post(f"{API}/verify-email", json={"token": victim.json()["dev_verification_token"], "password": "victim-chosen-pass-2"}).status_code == 204
    assert login(app, pw="attacker-pre-chosen-1").status_code == 401
    assert login(app, pw="victim-chosen-pass-2").status_code == 200


def test_confirmation_requires_a_strong_enough_password(env):
    app, _ = env
    token = reg(app).json()["dev_verification_token"]
    assert TestClient(app).post(f"{API}/verify-email", json={"token": token, "password": "short"}).status_code == 422
    assert TestClient(app).post(f"{API}/verify-email", json={"token": token, "password": PW}).status_code == 204


def test_verification_token_expires(env):
    app, Session = env
    r = reg(app)
    with Session() as db:
        later = datetime.now(timezone.utc) + timedelta(hours=config.get_settings().email_verification_ttl_hours, seconds=1)
        assert email_verification.confirm(db, r.json()["dev_verification_token"], PW, now=later) is None
        assert db.scalar(select(User)).email_verified_at is None


def test_verification_garbage_tokens_rejected(env):
    app, _ = env
    c = TestClient(app)
    assert c.post(f"{API}/verify-email", json={"token": "x" * 32, "password": PW}).status_code == 400
    assert c.post(f"{API}/verify-email", json={"token": "short", "password": PW}).status_code == 422


def test_verification_token_cannot_be_replayed_concurrently(env, tmp_path):
    app, Session = env
    token = reg(app).json()["dev_verification_token"]
    # separate connections (the in-memory fixture shares one, which would mix the threads' transactions)
    eng = create_engine(f"sqlite:///{tmp_path / 'race.db'}", connect_args={"check_same_thread": False, "timeout": 30})
    Base.metadata.create_all(eng)
    FileSession = sessionmaker(bind=eng)
    with Session() as src, FileSession() as dst:
        for u in src.scalars(select(User)):
            dst.merge(u)
        for t in src.scalars(select(EmailVerificationToken)):
            dst.merge(t)
        dst.commit()
    results = []

    def go():
        with FileSession() as db:
            try:
                results.append(email_verification.confirm(db, token, PW) is not None)
            except Exception:  # noqa: BLE001  (SQLite writer contention counts as "did not win")
                results.append(False)
    ts = [threading.Thread(target=go) for _ in range(6)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert results.count(True) == 1


def test_resend_is_generic_and_only_mails_unverified_accounts(env):
    app, _ = env
    reg(app, "pending@example.test")
    signup(app, "done@example.test")
    before = len(mails(app, "Confirm your"))
    a = TestClient(app).post(f"{API}/verify-email/resend", json={"email": "pending@example.test"})
    b = TestClient(app).post(f"{API}/verify-email/resend", json={"email": "done@example.test"})
    c = TestClient(app).post(f"{API}/verify-email/resend", json={"email": "ghost@example.test"})
    assert a.status_code == b.status_code == c.status_code == 202
    assert len(mails(app, "Confirm your")) == before + 1
    assert TestClient(app).post(f"{API}/verify-email", json={"token": a.json()["dev_verification_token"], "password": PW}).status_code == 204


def test_password_reset_proves_control_of_the_address(env):
    app, _ = env
    reg(app)
    tok = TestClient(app).post(f"{API}/password-reset/request", json={"email": EMAIL}).json()["dev_reset_token"]
    assert TestClient(app).post(f"{API}/password-reset/confirm", json={"token": tok, "new_password": "brand-new-passphrase-3"}).status_code == 204
    assert login(app, pw="brand-new-passphrase-3").status_code == 200


def test_verify_endpoint_is_throttled_per_ip(env):
    app, _ = env
    c = TestClient(app)
    codes = [c.post(f"{API}/verify-email", json={"token": f"{i:032d}", "password": PW}).status_code for i in range(12)]
    assert codes[:10] == [400] * 10 and codes[10] == 429


def test_account_deletion_removes_verification_tokens(env):
    app, Session = env
    signup(app)
    c = TestClient(app)
    c.post(f"{API}/login", json={"email": EMAIL, "password": PW})
    assert c.delete("/api/v1/account", headers={"X-CSRF-Token": c.cookies.get("ba_csrf")}).status_code == 204
    with Session() as db:
        assert db.scalars(select(EmailVerificationToken)).all() == []


# ------------------------------------------------------- Redis throttle (real Redis)
def test_redis_limiter_is_atomic_under_concurrency(real_redis, env):
    _, Session = env
    pol = throttle.Policy(limit=5, window=900, base_lock=60, max_lock=3600)
    n = 60

    def go():
        with Session() as db:
            throttle.Limiter(db, real_redis).fail("race", pol)
    ts = [threading.Thread(target=go) for _ in range(n)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert int(real_redis.hget(throttle.PREFIX + "race", "lo")) == n // 5  # no hit lost, none double-counted
    assert int(real_redis.hget(throttle.PREFIX + "race", "f")) == n % 5


def test_redis_limiter_lock_expiry_and_doubling(real_redis, env):
    _, Session = env
    pol = throttle.Policy(limit=3, window=900, base_lock=100, max_lock=250)
    t0 = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
    with Session() as db:
        lim = throttle.Limiter(db, real_redis)
        assert [lim.fail("k", pol, t0) for _ in range(3)] == [0, 0, 100]
        assert lim.locked_for("k", now=t0 + timedelta(seconds=50)) == 51
        assert lim.locked_for("k", now=t0 + timedelta(seconds=101)) == 0
        t1 = t0 + timedelta(seconds=200)
        assert [lim.fail("k", pol, t1) for _ in range(3)][-1] == 200   # doubled
        t2 = t1 + timedelta(seconds=300)
        assert [lim.fail("k", pol, t2) for _ in range(3)][-1] == 250   # capped
        lim.clear("k")
        assert lim.locked_for("k", now=t2) == 0


def test_redis_backed_login_lockout_and_keys_hold_no_plaintext(monkeypatch, real_redis):
    app, _ = make_app(monkeypatch, "redis", TRUSTED_PROXY_HOPS="1")
    app.state.auth_redis = real_redis
    signup(app)
    xff = lambda ip: {"X-Forwarded-For": ip}  # noqa: E731
    assert [login(app, pw="wrong-password-12", headers=xff("203.0.113.5")).status_code for _ in range(5)] == [401] * 5
    r = login(app, headers=xff("203.0.113.5"))                       # right password, but this address is locked
    assert r.status_code == 429 and 0 < int(r.headers["retry-after"]) <= 900
    keys = " ".join(real_redis.scan_iter(throttle.PREFIX + "*"))
    assert EMAIL not in keys and "203.0.113.5" not in keys and "owner" not in keys


def test_attacker_cannot_lock_the_owner_out_from_another_address(monkeypatch, real_redis):
    app, _ = make_app(monkeypatch, "redis", TRUSTED_PROXY_HOPS="1")
    app.state.auth_redis = real_redis
    signup(app)
    for _ in range(5):
        login(app, pw="guess-guess-guess1", headers={"X-Forwarded-For": "198.51.100.66"})
    assert login(app, pw="guess-guess-guess1", headers={"X-Forwarded-For": "198.51.100.66"}).status_code == 429
    assert login(app, headers={"X-Forwarded-For": "192.0.2.10"}).status_code == 200      # the owner, elsewhere


def test_distributed_guessing_hits_a_short_non_escalating_account_lock(monkeypatch, real_redis):
    app, _ = make_app(monkeypatch, "redis", TRUSTED_PROXY_HOPS="1")
    app.state.auth_redis = real_redis
    signup(app)
    for i in range(30):
        assert login(app, pw="guess-guess-guess1", headers={"X-Forwarded-For": f"10.1.0.{i}"}).status_code == 401
    r = login(app, headers={"X-Forwarded-For": "10.9.9.9"})
    assert r.status_code == 429 and int(r.headers["retry-after"]) <= 300   # capped at minutes, not hours


def test_mail_ceiling_is_silent_so_strangers_cannot_block_password_reset(monkeypatch, real_redis):
    app, _ = make_app(monkeypatch, "redis", TRUSTED_PROXY_HOPS="1")
    app.state.auth_redis = real_redis
    signup(app)
    codes = [TestClient(app).post(f"{API}/password-reset/request", json={"email": EMAIL},
                                  headers={"X-Forwarded-For": f"10.2.0.{i}"}).status_code for i in range(9)]
    assert codes == [202] * 9                                  # never a 429 that reveals or blocks anything
    assert len(mails(app, "Reset your")) == 6                  # but at most 6 mails an hour reach the owner


def test_throttle_fails_closed_when_redis_is_down(monkeypatch):
    app, _ = make_app(monkeypatch, "redis")
    app.state.auth_redis = redis_lib.Redis(host="127.0.0.1", port=1, socket_connect_timeout=0.2)
    r = login(app)
    assert r.status_code == 503 and "set-cookie" not in r.headers


def test_redis_backend_without_redis_configured_is_a_503_not_a_silent_fallback(monkeypatch):
    app, _ = make_app(monkeypatch, "redis", REDIS_URL="")  # also overrides any .env value
    assert login(app).status_code == 503


# ------------------------------------------------------- audit trail
def events(Session):
    with Session() as db:
        return [(e.event, e.outcome) for e in db.scalars(select(AuditEvent).order_by(AuditEvent.at, AuditEvent.id))]


def test_auth_events_are_recorded(env):
    app, Session = env
    reg(app)
    r = reg(app)  # a second request re-sends: only the newest link works
    TestClient(app).post(f"{API}/verify-email", json={"token": "z" * 32, "password": PW})
    TestClient(app).post(f"{API}/verify-email", json={"token": r.json()["dev_verification_token"], "password": PW})
    login(app, pw="wrong-password-12")
    c = TestClient(app)
    c.post(f"{API}/login", json={"email": EMAIL, "password": PW})
    c.post(f"{API}/logout", headers={"X-CSRF-Token": c.cookies.get("ba_csrf")})
    tok = TestClient(app).post(f"{API}/password-reset/request", json={"email": EMAIL}).json()["dev_reset_token"]
    TestClient(app).post(f"{API}/password-reset/confirm", json={"token": "q" * 32, "new_password": "brand-new-passphrase-3"})
    TestClient(app).post(f"{API}/password-reset/confirm", json={"token": tok, "new_password": "brand-new-passphrase-3"})
    got = set(events(Session))
    assert {("register_requested", "success"), ("email_verify_failed", "failure"), ("email_verified", "success"),
            ("login", "failure"), ("login", "success"), ("logout", "success"), ("reset_requested", "success"),
            ("reset_failed", "failure"), ("reset_completed", "success")} <= got
    # the second registration hit an unverified account, so it is logged as a resend, not as an existing account
    assert ("register_existing_account", "success") not in got


def test_lockout_and_rate_limit_are_audited(env):
    app, Session = env
    signup(app)
    for _ in range(6):
        login(app, pw="wrong-password-12")
    got = events(Session)
    assert ("lockout", "blocked") in got and ("rate_limited", "blocked") in got


def test_audit_trail_contains_no_secrets(monkeypatch):
    app, Session = make_app(monkeypatch, TRUSTED_PROXY_HOPS="1")
    signup(app)
    login(app, pw="wrong-password-12", headers={"X-Forwarded-For": "203.0.113.77"})
    tok = TestClient(app).post(f"{API}/password-reset/request", json={"email": EMAIL}).json()["dev_reset_token"]
    TestClient(app).post(f"{API}/password-reset/confirm", json={"token": tok, "new_password": "brand-new-passphrase-3"})
    with Session() as db:
        blob = " ".join(str(v) for e in db.scalars(select(AuditEvent)) for v in
                        (e.event, e.outcome, e.user_id, e.acct_digest, e.ip_digest, e.detail))
    for secret in (EMAIL, "owner", "203.0.113.77", PW, "wrong-password-12", tok, "brand-new-passphrase-3"):
        assert secret not in blob


def test_account_deletion_unlinks_audit_events_but_keeps_the_trail(env):
    app, Session = env
    signup(app)
    c = TestClient(app)
    c.post(f"{API}/login", json={"email": EMAIL, "password": PW})
    assert c.delete("/api/v1/account", headers={"X-CSRF-Token": c.cookies.get("ba_csrf")}).status_code == 204
    with Session() as db:
        rows = db.scalars(select(AuditEvent)).all()
        assert rows and all(r.user_id is None and r.acct_digest is None for r in rows )
        assert any(r.event == "account_deleted" for r in rows)


def test_audit_retention_purge(env):
    _, Session = env
    now = datetime(2026, 12, 20, tzinfo=timezone.utc)
    with Session() as db:
        audit.record(db, "login", "success", now=now - timedelta(days=200))
        audit.record(db, "login", "success", now=now - timedelta(days=5))
        assert audit.purge_older_than(db, 180, now=now) == 1
        assert len(db.scalars(select(AuditEvent)).all()) == 1


def test_audit_failure_never_breaks_sign_in(env, monkeypatch):
    app, _ = env
    signup(app)

    def boom(*a, **k):
        raise RuntimeError("audit store down")
    monkeypatch.setattr(audit, "AuditEvent", boom)
    assert login(app).status_code == 200


def test_audit_rejects_free_text_event_names(env):
    _, Session = env
    with Session() as db, pytest.raises(AssertionError):
        audit.record(db, "login for owner@example.test", "success")


# ------------------------------------------------------- launch safety
def test_server_entry_point_disables_uvicorn_proxy_headers(monkeypatch):
    """uvicorn trusts 127.0.0.1 by default and would let a client-supplied X-Forwarded-For replace its address
    (found live through the Next.js proxy); the supported entry point must switch that off."""
    import uvicorn
    from backend.app import asgi
    seen = {}
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: seen.update(k))
    asgi.main()
    assert seen["proxy_headers"] is False and seen["host"] == "127.0.0.1"
