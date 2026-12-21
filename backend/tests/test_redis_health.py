"""Redis operations: readiness reporting, outage logging, fail-closed throttling with no fallback."""

import logging
import os
import time

import pytest
import redis as redis_lib
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from authkit import API, EMAIL, PW, login, make_app, reg, signup
from backend.app.core import config, throttle
from backend.app.db.models import AuthThrottle

REDIS_URL = os.environ.get("BREACHALERT_TEST_REDIS_URL")
needs_redis = pytest.mark.skipif(not REDIS_URL, reason="BREACHALERT_TEST_REDIS_URL not set (real Redis required, no fakes)")
DEAD = "redis://:not-the-real-password@127.0.0.1:1/0"


@pytest.fixture(autouse=True)
def reset_throttle_health():
    throttle._h.update(failures=0, last_error=None, last_error_at=None, last_logged=0.0)
    yield


def ready(app):
    return TestClient(app).get("/ready")


# ------------------------------------------------------------------ /ready
@needs_redis
def test_ready_reports_redis_latency_persistence_and_subsystems(monkeypatch):
    app, _ = make_app(monkeypatch, "redis", REDIS_URL=REDIS_URL)
    r = ready(app)
    j = r.json()
    assert r.status_code == 200 and j["status"] == "ready" and j["redis"] == "ok" and j["problems"] == []
    assert isinstance(j["redis_latency_ms"], float) and j["redis_latency_ms"] < 1000
    assert j["redis_persistence"] in ("ok", "unknown") and j["redis_memory"] in ("ok", "unknown")
    assert j["throttle"]["backend"] == "redis" and j["throttle"]["status"] == "ok"
    assert j["email"]["provider"] == "mock" and "redis://" not in r.text


@needs_redis
def test_ready_flags_a_failing_append_only_file(monkeypatch):
    app, _ = make_app(monkeypatch, "redis", REDIS_URL=REDIS_URL)

    class FailingAof:   # the real client, except INFO says the AOF cannot be written
        def __init__(self, real):
            self._r = real

        def __getattr__(self, n):
            return getattr(self._r, n)

        def info(self, *a):
            return {**self._r.info(*a), "aof_last_write_status": "err"}
    app.state.redis = FailingAof(redis_lib.Redis.from_url(REDIS_URL, decode_responses=True))
    assert ready(app).json()["redis_persistence"] == "error"


def test_ready_is_503_when_redis_is_unreachable_and_never_prints_the_url(monkeypatch):
    app, _ = make_app(monkeypatch, "redis", REDIS_URL=DEAD)
    r = ready(app)
    assert r.status_code == 503 and r.json()["redis"] == "unavailable"
    assert "not-the-real-password" not in r.text and "redis://" not in r.text


@pytest.mark.parametrize("env,problem", [
    ({"ENV": "production", "EMAIL_PROVIDER": "brevo", "BREVO_API_KEY": "k", "EMAIL_FROM": "alerts@real-domain.io"}, "throttle_backend_not_redis_in_production"),
    ({"ENV": "production", "THROTTLE_BACKEND": "redis", "REDIS_URL": REDIS_URL or "redis://127.0.0.1:6379/0"}, "email_provider_mock_in_production"),
    ({"THROTTLE_BACKEND": "redis", "REDIS_URL": ""}, "redis_url_missing_for_auth_throttle"),
])
def test_ready_is_503_for_unsafe_configuration(monkeypatch, env, problem):
    monkeypatch.setenv("BREACHALERT_THROTTLE_BACKEND", env.get("THROTTLE_BACKEND", "database"))
    app, _ = make_app(monkeypatch, env.get("THROTTLE_BACKEND", "database"), **{k: v for k, v in env.items() if k != "THROTTLE_BACKEND"})
    if "REDIS_URL" in env and env["REDIS_URL"]:
        app.state.redis = redis_lib.Redis(host="127.0.0.1", port=1, socket_connect_timeout=0.2)  # keep the probe offline
    r = ready(app)
    assert problem in r.json()["problems"] and r.status_code == 503


# ------------------------------------------------------------------ outage behaviour
def test_outage_fails_closed_everywhere_with_no_fallback_store(monkeypatch):
    app, Session = make_app(monkeypatch, "redis", REDIS_URL=DEAD)
    app.state.auth_redis = redis_lib.Redis(host="127.0.0.1", port=1, socket_connect_timeout=0.2)
    c = TestClient(app)
    assert c.post(f"{API}/login", json={"email": EMAIL, "password": PW}).status_code == 503
    assert reg(app).status_code == 503
    assert c.post(f"{API}/password-reset/request", json={"email": EMAIL}).status_code == 503
    assert c.post(f"{API}/verify-email", json={"token": "x" * 32, "password": PW}).status_code == 503
    assert "set-cookie" not in login(app).headers
    with Session() as db:
        assert db.scalar(select(func.count()).select_from(AuthThrottle)) == 0   # nothing was quietly counted in the database


def test_outage_is_logged_once_per_interval_without_secrets_and_recovery_is_logged(monkeypatch, applogs):
    app, _ = make_app(monkeypatch, "redis", REDIS_URL=DEAD)
    app.state.auth_redis = redis_lib.Redis.from_url(DEAD, socket_connect_timeout=0.2)
    with applogs.at_level(logging.INFO):
        for _ in range(4):
            assert login(app).status_code == 503
    errors = [l for l in applogs.lines if "auth throttle store unavailable" in l]
    assert len(errors) == 1                                              # not one line per blocked login
    assert "failing closed" in errors[0] and "not-the-real-password" not in applogs.text and "redis://" not in applogs.text
    h = throttle.health()
    assert h["status"] == "unavailable" and h["consecutive_failures"] >= 4 and h["last_error"]
    assert "password" not in str(h)
    assert ready(app).json()["throttle"]["status"] == "unavailable"


@needs_redis
def test_recovery_is_detected_and_logged(monkeypatch, applogs):
    app, _ = make_app(monkeypatch, "redis", REDIS_URL=REDIS_URL)
    signup_ok = None
    app.state.auth_redis = redis_lib.Redis(host="127.0.0.1", port=1, socket_connect_timeout=0.2)
    with applogs.at_level(logging.INFO):
        assert login(app).status_code == 503
        app.state.auth_redis = redis_lib.Redis.from_url(REDIS_URL, decode_responses=True)   # Redis comes back
        assert login(app).status_code == 401                              # throttle works again (no such user)
    assert any("recovered" in l for l in applogs.lines) and throttle.health()["status"] == "ok"
    assert ready(app).json()["throttle"]["status"] == "ok"


@needs_redis
def test_auth_redis_client_uses_short_timeouts(monkeypatch):
    from backend.app.api.deps import _auth_redis
    app, _ = make_app(monkeypatch, "redis", REDIS_URL=REDIS_URL)

    class Req:
        pass
    req = Req()
    req.app = app
    kw = _auth_redis(req, required=True).connection_pool.connection_kwargs
    assert kw["socket_timeout"] == 1.0 and kw["socket_connect_timeout"] == 1.0   # a hung Redis must not hang sign-in
    assert kw["retry"].get_retries() == 0


def test_a_dead_redis_does_not_stall_sign_in(monkeypatch):
    app, _ = make_app(monkeypatch, "redis", REDIS_URL=DEAD)     # the real client factory: short timeouts, no retries
    t0 = time.perf_counter()
    assert login(app).status_code == 503
    assert time.perf_counter() - t0 < 3.5


def test_startup_logs_unreachable_redis_and_unsafe_production_config(monkeypatch, applogs):
    from backend.app.main import _log_startup_state
    make_app(monkeypatch, "redis", REDIS_URL=DEAD, ENV="production")
    with applogs.at_level(logging.INFO):
        _log_startup_state()
    text = applogs.text
    assert "UNREACHABLE" in text and "mock email provider" in text
    assert "not-the-real-password" not in text and "redis://" not in text
    make_app(monkeypatch, "database", ENV="production")
    with applogs.at_level(logging.INFO):
        _log_startup_state()
    assert "database throttle store" in applogs.text


def test_breaker_makes_refusals_fast_and_still_fails_closed(monkeypatch):
    """After one failed Redis call, further sign-ins are refused without touching Redis (no repeated DNS/connect timeout)."""
    import time as _t
    app, _ = make_app(monkeypatch, "redis", REDIS_URL=DEAD)
    calls = {"n": 0}

    class Boom:
        def register_script(self, *_):
            def f(*a, **k):
                calls["n"] += 1
                raise redis_lib.ConnectionError("down")
            return f
        def time(self):
            calls["n"] += 1
            raise redis_lib.ConnectionError("down")

    app.state.auth_redis = Boom()
    assert [login(app).status_code for _ in range(5)] == [503] * 5
    assert calls["n"] == 1                                        # only the first request reached Redis
    monkeypatch.setattr(_t, "time", lambda real=_t.time: real() + throttle.BREAKER_SECONDS + 1)
    assert login(app).status_code == 503 and calls["n"] == 2      # breaker closed again: Redis is retried
