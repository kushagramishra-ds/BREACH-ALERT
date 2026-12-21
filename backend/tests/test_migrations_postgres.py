"""Alembic migrations and the auth flows on a real PostgreSQL (set BREACHALERT_TEST_POSTGRES_URL).

The target database is wiped, so it must be a scratch database whose name ends in `_test`."""

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

os.environ.setdefault("BREACHALERT_ENCRYPTION_KEY", "-CAuIGuGJjbpKszBMsHFtA_27b2drvGBtI_FRv4yIcw=")
os.environ.setdefault("BREACHALERT_HMAC_KEY", "test_hmac_key_32_chars_minimum!")
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.orm import sessionmaker

from backend.app.api.deps import get_db
from backend.app.core import config
from backend.app.db.base import Base
from backend.app.db.models import AuditEvent, User
from backend.app.main import create_app

URL = os.environ.get("BREACHALERT_TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="BREACHALERT_TEST_POSTGRES_URL not set (real PostgreSQL required)")


@pytest.fixture
def pg(monkeypatch):
    assert URL.rsplit("/", 1)[-1].endswith("_test"), "refusing to wipe a database not named *_test"
    monkeypatch.setenv("BREACHALERT_DATABASE_URL", URL)
    eng = create_engine(URL)

    def wipe():
        with eng.begin() as c:
            c.execute(text("DROP SCHEMA public CASCADE"))
            c.execute(text("CREATE SCHEMA public"))
    wipe()
    cfg = Config(str(ROOT / "backend" / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend" / "migrations"))
    yield eng, cfg
    wipe()
    eng.dispose()


def insert_user(eng, uid="u1", digest="d" * 64, with_verified=None):
    cols = "id, email_encrypted, email_digest, password_hash, plan, created_at, updated_at"
    vals = ":id, 'x', :d, 'h', 'FREE', :t, :t"
    with eng.begin() as c:
        c.execute(text(f"INSERT INTO users ({cols}) VALUES ({vals})"), {"id": uid, "d": digest, "t": datetime(2026, 1, 1, tzinfo=timezone.utc)})


def test_upgrade_head_matches_models_and_full_roundtrip(pg):
    eng, cfg = pg
    command.upgrade(cfg, "head")
    with eng.connect() as c:
        diff = compare_metadata(MigrationContext.configure(c), Base.metadata)
    # Known, harmless: 0001 also created two redundant UNIQUE constraints next to the unique indexes the models declare.
    redundant = {"uq_breaches_name", "uq_notifications_idempotency_key"}
    diff = [d for d in diff if not (d[0] == "remove_constraint" and d[1].name in redundant)]
    assert diff == [], diff                      # otherwise migrations and models agree
    command.downgrade(cfg, "base")
    assert set(inspect(eng).get_table_names()) <= {"alembic_version"}
    command.upgrade(cfg, "head")
    assert {"auth_sessions", "audit_events", "email_verification_tokens"} <= set(inspect(eng).get_table_names())


def test_0005_backfills_existing_users_and_downgrade_keeps_data(pg):
    eng, cfg = pg
    command.upgrade(cfg, "0004_auth_hardening")
    insert_user(eng)
    command.upgrade(cfg, "head")
    with eng.connect() as c:
        assert c.execute(text("SELECT email_verified_at = created_at FROM users")).scalar() is True
    command.downgrade(cfg, "0004_auth_hardening")
    assert "email_verified_at" not in {c["name"] for c in inspect(eng).get_columns("users")}
    with eng.connect() as c:
        assert c.execute(text("SELECT count(*) FROM users")).scalar() == 1
    command.upgrade(cfg, "head")


def test_failed_migration_rolls_back_completely_and_can_be_retried(pg):
    eng, cfg = pg
    command.upgrade(cfg, "0004_auth_hardening")
    insert_user(eng)
    with eng.begin() as c:                       # a leftover object makes the last step of 0005 collide
        c.execute(text("CREATE TABLE audit_events (id int)"))
    with pytest.raises(Exception):
        command.upgrade(cfg, "head")
    insp = inspect(eng)
    assert "email_verified_at" not in {c["name"] for c in insp.get_columns("users")}   # transactional DDL: nothing half-applied
    assert "email_verification_tokens" not in insp.get_table_names()
    with eng.connect() as c:
        assert c.execute(text("SELECT version_num FROM alembic_version")).scalar() == "0004_auth_hardening"
        assert c.execute(text("SELECT count(*) FROM users")).scalar() == 1
    with eng.begin() as c:
        c.execute(text("DROP TABLE audit_events"))
    command.upgrade(cfg, "head")                 # recovery: simply re-run
    assert "email_verified_at" in {c["name"] for c in inspect(eng).get_columns("users")}


def test_auth_flows_on_postgres(pg, monkeypatch):
    eng, cfg = pg
    command.upgrade(cfg, "head")
    monkeypatch.setenv("BREACHALERT_THROTTLE_BACKEND", "database")
    config.get_settings.cache_clear()
    Session = sessionmaker(bind=eng)
    app = create_app()

    def _db():
        with Session() as db:
            yield db
    app.dependency_overrides[get_db] = _db
    from fastapi.testclient import TestClient
    api, pw = "/api/v1/auth", "correct-horse-battery-1"
    c = TestClient(app)
    r = c.post(f"{api}/register", json={"email": "pg@example.test", "password": pw})
    assert r.status_code == 202
    assert c.post(f"{api}/register", json={"email": "pg@example.test", "password": pw}).status_code == 202  # duplicate: same answer
    assert TestClient(app).post(f"{api}/login", json={"email": "pg@example.test", "password": pw}).status_code == 403
    token = c.post(f"{api}/verify-email/resend", json={"email": "pg@example.test"}).json()["dev_verification_token"]
    assert c.post(f"{api}/verify-email", json={"token": token, "password": pw}).status_code == 204
    assert c.post(f"{api}/verify-email", json={"token": token, "password": pw}).status_code == 400
    s = TestClient(app)
    assert s.post(f"{api}/login", json={"email": "pg@example.test", "password": pw}).status_code == 200
    assert s.get(f"{api}/me").status_code == 200
    assert s.post(f"{api}/logout", headers={"X-CSRF-Token": s.cookies.get("ba_csrf")}).status_code == 204
    codes = [TestClient(app).post(f"{api}/login", json={"email": "pg@example.test", "password": "wrong-password-12"}).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]                                   # DB throttle keys fit varchar(128)
    reset = c.post(f"{api}/password-reset/request", json={"email": "pg@example.test"}).json()["dev_reset_token"]
    assert c.post(f"{api}/password-reset/confirm", json={"token": reset, "new_password": "brand-new-passphrase-3"}).status_code == 204
    assert TestClient(app).post(f"{api}/login", json={"email": "pg@example.test", "password": "brand-new-passphrase-3"}).status_code == 200
    with Session() as db:
        assert {e.event for e in db.scalars(select(AuditEvent))} >= {"register_requested", "email_verified", "login", "lockout", "reset_completed"}
        assert db.scalar(select(User)).email_verified_at.tzinfo is not None   # timezone-aware on Postgres
