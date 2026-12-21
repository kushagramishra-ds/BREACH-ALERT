"""Small helpers shared by the auth test modules added after the security review."""

import os
import sys
from pathlib import Path

os.environ.setdefault("BREACHALERT_ENCRYPTION_KEY", "-CAuIGuGJjbpKszBMsHFtA_27b2drvGBtI_FRv4yIcw=")
os.environ.setdefault("BREACHALERT_HMAC_KEY", "test_hmac_key_32_chars_minimum!")
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.api.deps import get_db
from backend.app.core import config
from backend.app.db.base import Base
from backend.app.main import create_app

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


def reg(app, email=EMAIL, pw=PW, headers=None):
    return TestClient(app).post(f"{API}/register", json={"email": email, "password": pw}, headers=headers or {})


def confirm(app, token, pw=PW):
    return TestClient(app).post(f"{API}/verify-email", json={"token": token, "password": pw})


def signup(app, email=EMAIL, pw=PW):
    r = reg(app, email, pw)
    assert confirm(app, r.json()["dev_verification_token"], pw).status_code == 204


def login(app, email=EMAIL, pw=PW, headers=None):
    return TestClient(app).post(f"{API}/login", json={"email": email, "password": pw}, headers=headers or {})


def session_client(app, email=EMAIL, pw=PW):
    c = TestClient(app)
    assert c.post(f"{API}/login", json={"email": email, "password": pw}).status_code == 200
    return c


def csrf(c):
    return {"X-CSRF-Token": c.cookies.get("ba_csrf")}


def mails(app, subject_prefix=""):
    return [m for m in app.state.senders["email"].sent if m.subject.startswith(subject_prefix)]
