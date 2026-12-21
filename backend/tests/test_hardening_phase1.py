"""Phase 1 hardening: Argon2 configuration/rehash/concurrency and automated cleanup."""

import os
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest
import redis as redis_lib
from sqlalchemy import select, func

from authkit import EMAIL, PW, login, make_app, reg, signup, mails
from backend.app.core import config, security
from backend.app.db.models import (AuditEvent, AuthSession, AuthThrottle, EmailVerificationToken, PasswordResetToken, User)
from backend.app.services import audit, maintenance
from backend.app.services.auth import login as svc_login

REDIS_URL = os.environ.get("BREACHALERT_TEST_REDIS_URL")


# ------------------------------------------------------------------ Argon2
def test_defaults_meet_the_owasp_floor_and_weaker_settings_are_refused(monkeypatch):
    s = config.Settings(_env_file=None)
    assert (s.argon2_time_cost, s.argon2_memory_kib, s.argon2_parallelism) == (4, 65536, 2)
    for bad in ({"argon2_memory_kib": 8192}, {"argon2_time_cost": 1}, {"argon2_parallelism": 0}):
        with pytest.raises(Exception):
            config.Settings(_env_file=None, **bad)


def test_hashes_use_the_configured_parameters(monkeypatch):
    monkeypatch.setenv("BREACHALERT_ARGON2_TIME_COST", "3")
    monkeypatch.setenv("BREACHALERT_ARGON2_MEMORY_KIB", "32768")
    monkeypatch.setenv("BREACHALERT_ARGON2_PARALLELISM", "1")
    config.get_settings.cache_clear()
    h = security.hash_password("a-long-enough-password")
    assert h.startswith("$argon2id$") and "m=32768,t=3,p=1" in h
    assert security.verify_password("a-long-enough-password", h) and not security.verify_password("nope-nope-nope-1", h)


def test_old_hashes_are_upgraded_at_login_and_still_verify(monkeypatch):
    app, Session = make_app(monkeypatch, ARGON2_TIME_COST="2", ARGON2_MEMORY_KIB="19456", ARGON2_PARALLELISM="1")
    signup(app)
    with Session() as db:
        old = db.scalar(select(User)).password_hash
        assert "m=19456,t=2,p=1" in old
    monkeypatch.setenv("BREACHALERT_ARGON2_TIME_COST", "3")
    monkeypatch.setenv("BREACHALERT_ARGON2_MEMORY_KIB", "32768")
    config.get_settings.cache_clear()
    assert login(app, pw="wrong-password-12").status_code == 401
    with Session() as db:
        assert db.scalar(select(User)).password_hash == old        # a failed login never rewrites the hash
    assert login(app).status_code == 200
    with Session() as db:
        new = db.scalar(select(User)).password_hash
        assert new != old and "m=32768,t=3,p=1" in new and security.verify_password(PW, new)
    assert login(app).status_code == 200


def test_hashing_concurrency_is_capped(monkeypatch):
    monkeypatch.setenv("BREACHALERT_ARGON2_MAX_CONCURRENCY", "2")
    config.get_settings.cache_clear()
    live, peak, lock = 0, 0, threading.Lock()
    real = security.PasswordHasher.hash

    def spy(self, pw):
        nonlocal live, peak
        with lock:
            live += 1; peak = max(peak, live)
        time.sleep(0.05)
        out = real(self, pw)
        with lock:
            live -= 1
        return out
    monkeypatch.setattr(security.PasswordHasher, "hash", spy)
    ts = [threading.Thread(target=security.hash_password, args=("concurrent-password-1",)) for _ in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert peak <= 2                                              # memory bound: at most 2 x memory_kib at once


def test_benchmark_tool_prints_a_table_and_a_suggestion(capsys):
    from backend.app import dev_tools
    dev_tools.argon2_bench()
    out = capsys.readouterr().out
    assert "ms/hash" in out and "suggested" in out or "no candidate" in out


# ------------------------------------------------------------------ cleanup
NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)


def seed_rows(Session):
    with Session() as db:
        db.add(User(id="u1", email_encrypted="x", email_digest="d" * 64, password_hash="h"))
        db.commit()
        d = lambda days: NOW - timedelta(days=days)  # noqa: E731
        db.add_all([
            AuthSession(id="s-live", user_id="u1", created_at=d(1), expires_at=NOW + timedelta(hours=1), last_seen_at=d(0)),
            AuthSession(id="s-expired-old", user_id="u1", created_at=d(5), expires_at=d(3), last_seen_at=d(3)),
            AuthSession(id="s-expired-recent", user_id="u1", created_at=d(2), expires_at=d(0) - timedelta(hours=2), last_seen_at=d(1)),
            AuthSession(id="s-revoked-old", user_id="u1", created_at=d(5), expires_at=NOW + timedelta(hours=1), last_seen_at=d(4), revoked_at=d(3)),
            AuthSession(id="s-revoked-recent", user_id="u1", created_at=d(1), expires_at=NOW + timedelta(hours=1), last_seen_at=d(0), revoked_at=d(0)),
            PasswordResetToken(id="r-live", user_id="u1", token_hash="a" * 64, created_at=d(0), expires_at=NOW + timedelta(minutes=5)),
            PasswordResetToken(id="r-expired-old", user_id="u1", token_hash="b" * 64, created_at=d(9), expires_at=d(8)),
            PasswordResetToken(id="r-used-old", user_id="u1", token_hash="c" * 64, created_at=d(9), expires_at=NOW + timedelta(days=1), used_at=d(8)),
            EmailVerificationToken(id="v-live", user_id="u1", token_hash="d" * 64, created_at=d(0), expires_at=NOW + timedelta(hours=5)),
            EmailVerificationToken(id="v-expired-old", user_id="u1", token_hash="e" * 64, created_at=d(30), expires_at=d(29)),
            AuthThrottle(key="t-idle", failures=1, window_start=d(5), updated_at=d(5)),
            AuthThrottle(key="t-active", failures=1, window_start=d(0), updated_at=d(0)),
            AuditEvent(id="a-old", at=d(400), event="login", outcome="success"),
            AuditEvent(id="a-new", at=d(10), event="login", outcome="success"),
        ])
        db.commit()


def ids(db, model):
    return {r for r in db.scalars(select(model.id if hasattr(model, "id") else model.key))}


def test_cleanup_removes_only_dead_rows(monkeypatch):
    _, Session = make_app(monkeypatch)
    seed_rows(Session)
    with Session() as db:
        counts = maintenance.run_maintenance(db, NOW)
    assert counts == {"audit_events": 1, "sessions": 2, "reset_tokens": 2, "verification_tokens": 1, "throttle_rows": 1, "phone_codes": 0}
    with Session() as db:
        assert ids(db, AuthSession) == {"s-live", "s-expired-recent", "s-revoked-recent"}
        assert ids(db, PasswordResetToken) == {"r-live"} and ids(db, EmailVerificationToken) == {"v-live"}
        assert ids(db, AuthThrottle) == {"t-active"} and ids(db, AuditEvent) == {"a-new"}
        assert db.scalar(select(func.count()).select_from(User)) == 1      # never touches accounts


def test_cleanup_is_idempotent_and_honours_configured_retention(monkeypatch):
    _, Session = make_app(monkeypatch, AUDIT_RETENTION_DAYS="5")
    seed_rows(Session)
    with Session() as db:
        assert maintenance.run_maintenance(db, NOW)["audit_events"] == 2   # both events are older than 5 days
        assert sum(maintenance.run_maintenance(db, NOW).values()) == 0


def test_a_live_session_and_token_survive_cleanup_and_still_work(monkeypatch):
    app, Session = make_app(monkeypatch)
    signup(app)
    from authkit import session_client
    c = session_client(app)
    with Session() as db:
        maintenance.run_maintenance(db)
    assert c.get("/api/v1/auth/me").status_code == 200


@pytest.mark.skipif(not REDIS_URL, reason="BREACHALERT_TEST_REDIS_URL not set (real Redis required)")
def test_worker_maintenance_runs_once_per_interval_across_workers(monkeypatch):
    from backend.app.db import session as dbs
    app, Session = make_app(monkeypatch, AUDIT_CLEANUP_INTERVAL_SECONDS="3600")
    seed_rows(Session)
    monkeypatch.setattr(dbs, "get_session_factory", lambda: Session)
    r = redis_lib.Redis.from_url(REDIS_URL, decode_responses=True)
    r.delete("ba:maintenance:lock")
    a, b = (maintenance.make_maintenance(config.get_settings(), r) for _ in range(2))
    first, second = a(), b()
    assert first is not None and first["audit_events"] >= 1 and second is None    # the lock stops the second worker
    assert 0 < r.ttl("ba:maintenance:lock") <= 3600
    r.delete("ba:maintenance:lock")


@pytest.mark.skipif(not REDIS_URL, reason="BREACHALERT_TEST_REDIS_URL not set (real Redis required)")
def test_a_failing_maintenance_run_is_logged_by_class_and_retried_next_tick(monkeypatch, applogs):
    import logging
    from backend.app.db import session as dbs
    make_app(monkeypatch)
    r = redis_lib.Redis.from_url(REDIS_URL, decode_responses=True)
    r.delete("ba:maintenance:lock")

    class BrokenFactory:
        def __call__(self):
            raise RuntimeError("db password=hunter2 down")
    monkeypatch.setattr(dbs, "get_session_factory", lambda: BrokenFactory())
    run = maintenance.make_maintenance(config.get_settings(), r)
    with applogs.at_level(logging.INFO):
        assert run() is None
    assert "maintenance failed (RuntimeError)" in applogs.text and "hunter2" not in applogs.text
    assert r.exists("ba:maintenance:lock") == 0                         # released, so the next tick retries


def test_run_step_survives_a_maintenance_crash(applogs):
    import logging
    from backend.app.jobs.runner import run_step

    class W:
        def process_one(self):
            return "idle"

    class S:
        def tick(self):
            pass

    def boom():
        raise RuntimeError("secret=hunter2")
    with applogs.at_level(logging.INFO):
        assert run_step(W(), S(), None, boom) == "idle"
    assert "maintenance step failed (RuntimeError)" in applogs.text and "hunter2" not in applogs.text


# ------------------------------------------------------------------ passwords that contain the email
from fastapi.testclient import TestClient  # noqa: E402

from authkit import API, confirm, csrf, session_client  # noqa: E402
from backend.app.core.password_rules import contains_identity  # noqa: E402


@pytest.mark.parametrize("pw,email,hit", [
    ("owner@example.test", "owner@example.test", True), ("Owner-Example.Test-1", "owner@example.test", True),
    ("xx-OWNER-yyyy-1234", "owner@example.test", True), ("unusual-horse-staple-42", "owner@example.test", False),
    ("abc-defghijkl-1234", "abc@example.test", False),     # local part shorter than 4 characters is ignored
])
def test_identity_rule(pw, email, hit):
    assert contains_identity(pw, email) is hit


def test_register_confirm_reset_and_change_all_refuse_passwords_containing_the_email(monkeypatch):
    app, _ = make_app(monkeypatch)
    weak = "my-owner-password-1"
    r = TestClient(app).post(f"{API}/register", json={"email": EMAIL, "password": weak})
    assert r.status_code == 422 and r.json()["error_type"] == "password-too-similar"
    token = reg(app).json()["dev_verification_token"]
    assert confirm(app, token, weak).status_code == 422
    assert confirm(app, token, PW).status_code == 204                      # the link was not consumed by the refusal
    rt = TestClient(app).post(f"{API}/password-reset/request", json={"email": EMAIL}).json()["dev_reset_token"]
    c = TestClient(app)
    assert c.post(f"{API}/password-reset/confirm", json={"token": rt, "new_password": weak}).status_code == 422
    assert c.post(f"{API}/password-reset/confirm", json={"token": rt, "new_password": "another-unusual-passphrase-7"}).status_code == 204
    s = session_client(app, pw="another-unusual-passphrase-7")
    assert s.post(f"{API}/password", json={"current_password": "another-unusual-passphrase-7", "new_password": weak}, headers=csrf(s)).status_code == 422
