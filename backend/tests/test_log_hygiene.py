"""No API key, token, password, address or link may reach application logs, repr()s, API errors or a real server's output."""

import logging
import os
import subprocess
import sys
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from authkit import API, EMAIL, PW, ROOT, csrf, confirm, login, make_app, mails, reg, session_client, signup
from backend.app.core.logging import JsonFormatter
from backend.app.notifications import auth_mail
from backend.app.notifications.base import Message, SendResult
from backend.app.notifications.senders import MockSender
from backend.app.services.password_screen import PasswordScreen
from test_auth_mail_brevo import KEY, FakeBrevo
from test_password_screen import BAD, FakeHibp
from test_proxy_headers import free_port

NEW_PW, OTHER = "another-unusual-passphrase-7", "other@example.test"


class Everything(logging.Handler):
    """Formats every record the way production does (JSON incl. tracebacks), at DEBUG, for every logger."""

    def __init__(self):
        super().__init__(logging.DEBUG)
        self.setFormatter(JsonFormatter())
        self.out: list[str] = []

    def emit(self, record):
        self.out.append(self.format(record))

    @property
    def text(self):
        return "\n".join(self.out)


@pytest.fixture
def everything():
    h = Everything()
    root = logging.getLogger()
    old = root.level
    yield h
    root.removeHandler(h)
    root.setLevel(old)


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(auth_mail.time, "sleep", lambda s: None)
    auth_mail.state.consecutive_failures = 0


def attach(h):
    root = logging.getLogger()
    root.addHandler(h)
    root.setLevel(logging.DEBUG)


class Exploding:
    """A sender whose exception text contains everything sensitive."""
    simulated = False

    def send(self, m):
        raise RuntimeError(f"boom key={KEY} to={m.to} body={m.body}")


def body_tokens(sg):
    import re
    return [t for b in sg.bodies() for t in re.findall(r"token=([A-Za-z0-9_\-]+)", b["textContent"])]


def test_a_full_account_lifecycle_with_every_failure_mode_leaves_no_secret_in_any_log(monkeypatch, everything):
    from backend.app.core import throttle
    big = throttle.Policy(limit=10_000, window=3600, base_lock=60, max_lock=60)   # one test client IP, many scenarios
    for name in ("REGISTER_IP", "RESET_REQUEST_IP", "RESET_REQUEST_ACCOUNT", "RESET_CONFIRM_IP", "LOGIN_ACCOUNT", "LOGIN_IP"):
        monkeypatch.setattr(throttle, name, big)
    sg = FakeBrevo()
    app, _ = make_app(monkeypatch)
    app.state.senders = {"email": sg.sender(), "sms": MockSender("sms")}
    app.state.password_screen = PasswordScreen(FakeHibp().client())
    attach(everything)
    secrets = [KEY, PW, NEW_PW, BAD, "short", EMAIL, OTHER, "ghost@example.test", "wrong-password-12"]

    t = reg(app).json()["dev_verification_token"]; secrets.append(t)
    assert confirm(app, t, BAD).status_code == 422                                   # breached password
    assert TestClient(app).post(f"{API}/verify-email", json={"token": t, "password": "short"}).status_code == 422
    assert TestClient(app).post(f"{API}/verify-email", json={"token": "z" * 40, "password": PW}).status_code == 400
    assert confirm(app, t, PW).status_code == 204
    login(app, pw="wrong-password-12"); assert login(app).status_code == 200
    reg(app)                                                                        # existing account notice
    t2 = reg(app, OTHER).json()["dev_verification_token"]; secrets.append(t2)
    secrets.append(TestClient(app).post(f"{API}/verify-email/resend", json={"email": OTHER}).json()["dev_verification_token"])
    TestClient(app).post(f"{API}/verify-email/resend", json={"email": "ghost@example.test"})
    rt = TestClient(app).post(f"{API}/password-reset/request", json={"email": EMAIL}).json()["dev_reset_token"]; secrets.append(rt)
    TestClient(app).post(f"{API}/password-reset/request", json={"email": "ghost@example.test"})
    assert TestClient(app).post(f"{API}/password-reset/confirm", json={"token": "q" * 40, "new_password": NEW_PW}).status_code == 400
    assert TestClient(app).post(f"{API}/password-reset/confirm", json={"token": rt, "new_password": BAD}).status_code == 422
    assert TestClient(app).post(f"{API}/password-reset/confirm", json={"token": rt, "new_password": NEW_PW}).status_code == 204
    c = session_client(app, pw=NEW_PW)
    c.post(f"{API}/password", json={"current_password": "wrong-password-12", "new_password": PW}, headers=csrf(c))
    c.post(f"{API}/password", json={"current_password": NEW_PW, "new_password": PW}, headers=csrf(c))
    # provider failure modes, each carrying sensitive text in the provider's own reply
    for status, body in ((500, {}), (401, {"code": "unauthorized", "message": f"key {KEY} for {EMAIL}"}), (402, {"code": "not_enough_credits"}),
                         (400, {"code": "invalid_parameter", "message": f"bad address {EMAIL}"}), (429, {"message": EMAIL})):
        bad = FakeBrevo()
        bad.handler = lambda r, s=status, b=body: httpx.Response(s, json=b)
        app.state.senders["email"] = bad.sender()
        secrets.append(reg(app, f"f{status}@example.test").json()["dev_verification_token"])
        secrets.append(f"f{status}@example.test")
    for exc in (httpx.ConnectTimeout, httpx.ConnectError, httpx.ReadError):
        bad = FakeBrevo(exc=exc)
        app.state.senders["email"] = bad.sender()
        reg(app, "net@example.test")
    app.state.senders["email"] = Exploding()
    secrets.append(reg(app, "boom@example.test").json()["dev_verification_token"])
    secrets += body_tokens(sg) + ["verify-email?token", "reset-password?token", "/forgot-password", "api-key"]
    assert everything.out, "the test must actually capture logs"
    leaked = [s for s in set(secrets) if s in everything.text]
    assert leaked == [] , f"{len(leaked)} secret value(s) reached the logs"


def test_the_delivery_log_names_only_the_kind_and_a_fixed_reason(monkeypatch, everything):
    sg = FakeBrevo(*[503] * 3)
    app, _ = make_app(monkeypatch)
    app.state.senders = {"email": sg.sender(), "sms": MockSender("sms")}
    attach(everything)
    reg(app)
    lines = [l for l in everything.out if "breachalert.auth_mail" in l]
    assert len(lines) == 1 and "verify-account NOT delivered: provider status 503" in lines[0]


def test_repr_and_str_of_messages_results_and_senders_hide_sensitive_values(monkeypatch):
    m = Message("email", EMAIL, f"https://app/verify-email?token=SECRETTOKEN {KEY}", "verify-account:abc123", "s")
    r = SendResult(False, False, "provider status 500")
    sender = FakeBrevo().sender()
    for obj in (m, r, sender, str(m), str(sender), repr(vars(m)).replace(EMAIL, "<to>").replace("SECRETTOKEN", "<t>")):
        text = repr(obj) + str(obj)
        assert "SECRETTOKEN" not in text.replace("<t>", "") or obj is vars
    assert KEY not in repr(m) + repr(sender) + str(sender) and EMAIL not in repr(m) and "SECRETTOKEN" not in repr(m)


def test_idempotency_keys_carry_no_token_fragment_or_user_id(monkeypatch):
    app, Session = make_app(monkeypatch)
    t = reg(app).json()["dev_verification_token"]
    rt = None
    confirm(app, t)
    rt = TestClient(app).post(f"{API}/password-reset/request", json={"email": EMAIL}).json()["dev_reset_token"]
    TestClient(app).post(f"{API}/password-reset/confirm", json={"token": rt, "new_password": NEW_PW})
    reg(app)
    from sqlalchemy import select
    from backend.app.db.models import User
    uid = Session().scalar(select(User)).id
    sent = app.state.senders["email"].sent
    assert len(sent) >= 4
    for m in sent:
        for frag in (t[:6], rt[:6], uid):
            assert frag not in m.idempotency_key and frag not in repr(m)
        assert m.idempotency_key.split(":")[0] in ("verify-account", "pwreset", "pwchanged", "register-existing")


def test_validation_errors_do_not_echo_submitted_secrets(monkeypatch):
    app, _ = make_app(monkeypatch)
    c = TestClient(app)
    token, pw = "T" * 40, "tiny"
    for path, body in ((f"{API}/verify-email", {"token": token, "password": pw}), (f"{API}/register", {"email": "x" * 5, "password": pw}),
                       (f"{API}/password-reset/confirm", {"token": token, "new_password": pw}), (f"{API}/login", {"email": 5, "password": pw})):
        r = c.post(path, json=body)
        assert r.status_code == 422 and token not in r.text and pw not in r.text


def test_http_client_loggers_stay_quiet_so_urls_and_headers_are_never_logged(monkeypatch):
    make_app(monkeypatch)
    for name in ("httpx", "httpcore", "urllib3"):
        assert logging.getLogger(name).getEffectiveLevel() >= logging.WARNING


def test_verification_link_is_built_from_configuration_never_from_request_headers(monkeypatch):
    app, _ = make_app(monkeypatch, FRONTEND_URL="https://app.breachalert.io")
    r = TestClient(app).post(f"{API}/register", json={"email": EMAIL, "password": PW},
                             headers={"Host": "evil.example", "X-Forwarded-Host": "evil.example", "Origin": "https://evil.example",
                                      "Referer": "https://evil.example/"})
    assert r.status_code == 202
    (m,) = mails(app, "Confirm")
    assert "https://app.breachalert.io/verify-email?token=" in m.body and "evil.example" not in m.body
    TestClient(app).post(f"{API}/password-reset/request", json={"email": EMAIL}, headers={"Host": "evil.example", "X-Forwarded-Host": "evil.example"})


def test_no_token_echo_with_a_real_provider_even_outside_production(monkeypatch):
    app, _ = make_app(monkeypatch, EMAIL_PROVIDER="brevo", BREVO_API_KEY=KEY)
    app.state.senders = {"email": FakeBrevo().sender(), "sms": MockSender("sms")}
    assert reg(app).json() == {"accepted": True, "dev_verification_token": None}
    assert TestClient(app).post(f"{API}/password-reset/request", json={"email": EMAIL}).json() == {"accepted": True, "dev_reset_token": None}


def test_a_real_server_process_never_writes_secrets_to_its_output(tmp_path):
    """Real uvicorn + real access log: tokens and passwords travel in POST bodies, never in URLs or log lines."""
    port, out = free_port(), tmp_path / "server.log"
    env = {**os.environ, "BREACHALERT_DATABASE_URL": f"sqlite:///{tmp_path / 's.db'}", "BREACHALERT_THROTTLE_BACKEND": "database",
           "BREACHALERT_REDIS_URL": "", "BREACHALERT_PWNED_PASSWORDS_ENABLED": "false", "BREACHALERT_PORT": str(port),
           "BREACHALERT_ENV": "development", "BREACHALERT_LOG_LEVEL": "DEBUG"}
    with open(out, "wb") as f:
        proc = subprocess.Popen([sys.executable, "-m", "backend.app.asgi"], cwd=ROOT, env=env, stdout=f, stderr=subprocess.STDOUT)
        try:
            base = f"http://127.0.0.1:{port}/api/v1/auth"
            for _ in range(100):
                try:
                    if httpx.get(f"http://127.0.0.1:{port}/health", timeout=1).status_code == 200:
                        break
                except httpx.HTTPError:
                    time.sleep(0.2)
            secrets = [PW, NEW_PW, "wrong-password-12", EMAIL]
            t = httpx.post(base + "/register", json={"email": EMAIL, "password": PW}).json()["dev_verification_token"]
            httpx.post(base + "/verify-email", json={"token": t, "password": PW})
            httpx.post(base + "/login", json={"email": EMAIL, "password": "wrong-password-12"})
            rt = httpx.post(base + "/password-reset/request", json={"email": EMAIL}).json()["dev_reset_token"]
            httpx.post(base + "/password-reset/confirm", json={"token": rt, "new_password": NEW_PW})
            httpx.post(base + "/verify-email", json={"token": "x" * 30, "password": "short"})
            secrets += [t, rt]
        finally:
            proc.terminate()
            proc.wait(timeout=10)
    log = out.read_text(errors="replace")
    assert "POST /api/v1/auth/register" in log                      # the access log is really there
    assert [s for s in secrets if s in log] == []
