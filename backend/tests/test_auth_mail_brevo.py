"""Account mail through the real Brevo adapter over a mocked transport: request shape, links, retries,
failure handling and secret hygiene. This verifies OUR side of the integration; it does not prove Brevo delivers
(that needs a real key: `python -m backend.app.dev_tools mail-check you@example.com`)."""

import logging
import re

import httpx
import pytest
from fastapi.testclient import TestClient

from authkit import API, EMAIL, PW, confirm, login, make_app, reg
from backend.app.notifications import auth_mail
from backend.app.notifications.senders import BREVO_URL, BrevoSender, MockSender, build_senders

KEY = "xkeysib-super-secret-test-key-0123456789"
FROM = "alerts@breachalert.example"
NAME = "BreachAlert"
LINK = re.compile(r"https?://[^\s]+\?token=([A-Za-z0-9_\-]+)")


class FakeBrevo:
    def __init__(self, *statuses, exc=None):
        self.requests, self.statuses, self.exc = [], list(statuses), exc

    def handler(self, request):
        self.requests.append(request)
        if self.exc:
            raise self.exc("simulated", request=request)
        return httpx.Response(self.statuses.pop(0) if self.statuses else 201)

    def sender(self):
        return BrevoSender(KEY, FROM, NAME, client=httpx.Client(transport=httpx.MockTransport(self.handler)))

    def bodies(self):
        import json
        return [json.loads(r.content) for r in self.requests]


@pytest.fixture(autouse=True)
def fast_retries(monkeypatch):
    monkeypatch.setattr(auth_mail.time, "sleep", lambda s: None)
    auth_mail.state.consecutive_failures = 0
    yield


def app_with(monkeypatch, sg, **kw):
    app, Session = make_app(monkeypatch, **kw)
    app.state.senders = {"email": sg.sender(), "sms": MockSender("sms")}
    return app, Session


def token_in(body):
    return LINK.search(body["textContent"]).group(1)


# ------------------------------------------------------------------ what we send
def test_registration_confirmation_reset_and_notice_use_the_documented_brevo_request(monkeypatch):
    sg = FakeBrevo()
    app, _ = app_with(monkeypatch, sg)
    t = reg(app).json()["dev_verification_token"]
    (r,) = sg.requests
    assert (r.method, str(r.url)) == ("POST", BREVO_URL)
    assert r.headers["api-key"] == KEY and "authorization" not in r.headers and r.headers["content-type"] == "application/json"
    b = sg.bodies()[0]
    assert b["to"] == [{"email": EMAIL, "contactPixelTrackingConsent": False, "removeTrackingPixel": True}]
    assert b["sender"] == {"name": NAME, "email": FROM} and b["subject"].startswith("Confirm")
    assert token_in(b) == t                                   # the mailed link is the real, working token
    assert "<a " not in b["htmlContent"].lower() and token_in(b) in b["htmlContent"]   # URL is plain text: nothing to wrap in a redirector
    assert confirm(app, token_in(b)).status_code == 204
    # password reset, using only what the mail contains
    TestClient(app).post(f"{API}/password-reset/request", json={"email": EMAIL})
    reset = sg.bodies()[-1]
    assert reset["subject"].startswith("Reset") and "/reset-password?token=" in reset["textContent"]
    new_pw = "another-unusual-passphrase-7"
    assert TestClient(app).post(f"{API}/password-reset/confirm", json={"token": token_in(reset), "new_password": new_pw}).status_code == 204
    assert sg.bodies()[-1]["subject"].startswith("Your BreachAlert password was changed")
    assert login(app, pw=new_pw).status_code == 200


def test_existing_address_gets_the_notice_and_unknown_address_gets_nothing(monkeypatch):
    sg = FakeBrevo()
    app, _ = app_with(monkeypatch, sg)
    reg(app)
    confirm(app, token_in(sg.bodies()[0]))
    sg.requests.clear()
    reg(app)                                                   # already registered
    TestClient(app).post(f"{API}/password-reset/request", json={"email": "ghost@example.test"})
    assert [b["subject"] for b in sg.bodies()] == ["You already have a BreachAlert account"]


# ------------------------------------------------------------------ failures
def test_transient_failures_are_retried_then_succeed(monkeypatch, applogs):
    sg = FakeBrevo(429, 503, 201)
    app, _ = app_with(monkeypatch, sg)
    with applogs.at_level(logging.INFO, logger="breachalert.auth_mail"):
        assert reg(app).status_code == 202
    assert len(sg.requests) == 3 and "sent" in applogs.text and auth_mail.health()["consecutive_failures"] == 0


def test_persistent_outage_is_logged_visibly_without_breaking_the_response(monkeypatch, applogs):
    sg = FakeBrevo(*[503] * 10)
    app, _ = app_with(monkeypatch, sg)
    with applogs.at_level(logging.INFO, logger="breachalert.auth_mail"):
        r = reg(app)
    assert r.status_code == 202                                # the caller learns nothing about delivery
    assert len(sg.requests) == 3                               # bounded retries
    assert "NOT delivered" in applogs.text and "provider status 503" in applogs.text
    for secret in (EMAIL, "owner", KEY, r.json()["dev_verification_token"]):
        assert secret not in applogs.text
    assert auth_mail.health()["consecutive_failures"] == 1


def test_rejected_credentials_are_not_retried_and_say_so(monkeypatch, applogs):
    sg = FakeBrevo(401)
    app, _ = app_with(monkeypatch, sg)
    with applogs.at_level(logging.INFO, logger="breachalert.auth_mail"):
        reg(app)
    assert len(sg.requests) == 1                               # a bad key will not fix itself
    assert "rejected credentials, IP or sender (401)" in applogs.text and KEY not in applogs.text


def test_health_degrades_after_repeated_failures_and_recovers(monkeypatch):
    sg = FakeBrevo(*[403] * 3)
    app, _ = app_with(monkeypatch, sg)
    for i in range(3):
        reg(app, f"user{i}@example.test")
    assert auth_mail.health()["status"] == "degraded"
    reg(app, "later@example.test")                              # provider answers 201 again
    assert auth_mail.health() == {"status": "ok", "consecutive_failures": 0}


@pytest.mark.parametrize("exc", [httpx.ConnectTimeout, httpx.ConnectError])
def test_timeouts_and_network_errors_are_retryable_and_leak_nothing(monkeypatch, applogs, exc):
    sg = FakeBrevo(exc=exc)
    app, _ = app_with(monkeypatch, sg)
    with applogs.at_level(logging.INFO, logger="breachalert.auth_mail"):
        assert reg(app).status_code == 202
    assert len(sg.requests) == 3 and "NOT delivered" in applogs.text
    assert KEY not in applogs.text and EMAIL not in applogs.text


def test_a_sender_that_raises_never_surfaces_to_the_user(monkeypatch, applogs):
    app, _ = make_app(monkeypatch)

    class Boom:
        def send(self, m):
            raise RuntimeError(f"explodes with {m.to}")
    app.state.senders = {"email": Boom(), "sms": MockSender("sms")}
    with applogs.at_level(logging.INFO, logger="breachalert.auth_mail"):
        assert reg(app).status_code == 202
    assert "sender raised RuntimeError" in applogs.text and EMAIL not in applogs.text


# ------------------------------------------------------------------ configuration and secrets
def test_secret_never_appears_in_repr_or_errors():
    s = BrevoSender(KEY, FROM)
    assert KEY not in repr(s) and KEY not in str(vars(s).get("_client", ""))
    r = FakeBrevo(401, 500).sender().send(__import__("backend.app.notifications.base", fromlist=["Message"]).Message("email", EMAIL, "b", "k", "s"))
    assert KEY not in (r.error or "") and EMAIL not in (r.error or "")


def test_brevo_provider_requires_a_key_and_never_falls_back_to_mock(monkeypatch):
    app, _ = make_app(monkeypatch, EMAIL_PROVIDER="brevo", BREVO_API_KEY="")
    from backend.app.core import config
    with pytest.raises(ValueError, match="BREVO_API_KEY"):
        build_senders(config.get_settings())
    monkeypatch.setenv("BREACHALERT_EMAIL_PROVIDER", "carrier-pigeon")
    config.get_settings.cache_clear()
    with pytest.raises(ValueError):
        build_senders(config.get_settings())


def test_brevo_selected_by_config_builds_the_real_adapter(monkeypatch):
    make_app(monkeypatch, EMAIL_PROVIDER="brevo", BREVO_API_KEY=KEY, EMAIL_FROM=FROM)
    from backend.app.core import config
    assert isinstance(build_senders(config.get_settings())["email"], BrevoSender)


def test_mail_check_refuses_the_mock_provider(monkeypatch, capsys):
    import sys
    from backend.app import dev_tools
    monkeypatch.setenv("BREACHALERT_EMAIL_PROVIDER", "mock")
    monkeypatch.setattr(sys, "argv", ["dev_tools", "mail-check", "me@example.test"])
    with pytest.raises(SystemExit) as e:
        dev_tools.mail_check()
    assert "nothing was sent" in str(e.value)


def test_mail_check_reports_only_the_outcome(monkeypatch, capsys):
    import sys
    from backend.app import dev_tools
    from backend.app.core import config
    sg = FakeBrevo(401)
    monkeypatch.setenv("BREACHALERT_EMAIL_PROVIDER", "brevo")
    monkeypatch.setenv("BREACHALERT_BREVO_API_KEY", KEY)
    monkeypatch.setattr(sys, "argv", ["dev_tools", "mail-check", "me@example.test"])
    mock_client = httpx.Client(transport=httpx.MockTransport(sg.handler))
    real_init = BrevoSender.__init__
    monkeypatch.setattr(BrevoSender, "__init__", lambda self, k, f, client=None: real_init(self, k, f, client=mock_client))
    config.get_settings.cache_clear()
    with pytest.raises(SystemExit) as e:
        dev_tools.mail_check()
    assert "NOT accepted" in str(e.value) and KEY not in str(e.value) and "me@example.test" not in str(e.value)


# ------------------------------------------------------------------ Brevo specifics
def test_html_part_escapes_content_and_never_creates_anchors():
    from backend.app.notifications.base import Message
    sg = FakeBrevo()
    sg.sender().send(Message("email", EMAIL, "Hi <b>x</b> & <script>alert(1)</script>\nhttps://app.example/reset-password?token=abc", "k", "s"))
    html = sg.bodies()[0]["htmlContent"]
    assert "<script>" not in html and "&lt;script&gt;" in html and "<br>" in html and "<a " not in html.lower()
    assert sg.bodies()[0]["textContent"].startswith("Hi <b>x</b>")      # the text part is verbatim


@pytest.mark.parametrize("status,body,retry,expect", [
    (402, {"code": "not_enough_credits", "message": "owner@example.test"}, False, "out of credits"),
    (400, {"code": "invalid_parameter", "message": "bad address owner@example.test"}, False, "(400: invalid_parameter)"),
    (400, {"code": "owner@example.test", "message": "x"}, False, "provider rejected request (400)"),   # not code-shaped: dropped
    (400, "not json at all", False, "provider rejected request (400)"),
    (429, {"code": "too_many_requests", "message": "slow down"}, True, "provider status 429"),
    (503, {}, True, "provider status 503"),
    (403, {"code": "permission_denied", "message": "IP 203.0.113.9 is not authorised"}, False, "credentials, IP or sender (403)"),
])
def test_status_mapping_surfaces_only_safe_fixed_text(status, body, retry, expect):
    from backend.app.notifications.base import Message
    sender = FakeBrevo(status).sender()
    sender._client = httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(status, json=body) if isinstance(body, dict) else httpx.Response(status, text=body)))
    out = sender.send(Message("email", EMAIL, "b", "k", "s"))
    assert (out.ok, out.retryable) == (False, retry) and expect in out.error
    assert "example.test" not in out.error and "203.0.113" not in out.error and "slow down" not in out.error


def test_links_and_tokens_never_reach_logs_even_on_failure(monkeypatch, applogs):
    sg = FakeBrevo(*[500] * 3)
    app, _ = app_with(monkeypatch, sg)
    with applogs.at_level(logging.DEBUG):
        r = reg(app)
    token = r.json()["dev_verification_token"]
    assert "NOT delivered" in applogs.text and token not in applogs.text and "verify-email" not in applogs.text
    mail_log = "\n".join(l for l in applogs.lines if "breachalert.auth_mail" in l)
    assert "NOT delivered" in mail_log and "http" not in mail_log and "token" not in mail_log   # no URL of any kind


def test_the_key_is_only_ever_sent_to_the_fixed_brevo_host(monkeypatch):
    sg = FakeBrevo()
    app, _ = app_with(monkeypatch, sg)
    reg(app)
    assert {r.url.host for r in sg.requests} == {"api.brevo.com"} and all(r.url.scheme == "https" for r in sg.requests)
    assert "brevo_base_url" not in config_fields()


def config_fields():
    from backend.app.core.config import Settings
    return set(Settings.model_fields)


def test_sendgrid_is_gone_so_a_stale_config_fails_loudly(monkeypatch):
    from backend.app.core import config
    make_app(monkeypatch, EMAIL_PROVIDER="sendgrid")
    with pytest.raises(ValueError, match="unknown email provider"):
        build_senders(config.get_settings())


def test_brevo_adapter_receives_name_and_sender_from_config(monkeypatch):
    make_app(monkeypatch, EMAIL_PROVIDER="brevo", BREVO_API_KEY=KEY, EMAIL_FROM="alerts@real-domain.io", EMAIL_FROM_NAME="Acme Alerts")
    from backend.app.core import config
    sender = build_senders(config.get_settings())["email"]
    assert (sender._from, sender._name, sender._key) == ("alerts@real-domain.io", "Acme Alerts", KEY)


# ------------------------------------------------------------------ production readiness
def ready_problems(monkeypatch, **env):
    app, _ = make_app(monkeypatch, "database", **env)
    r = TestClient(app).get("/ready")
    return r.status_code, r.json()["problems"], r.text


GOOD = dict(ENV="production", EMAIL_PROVIDER="brevo", BREVO_API_KEY=KEY, EMAIL_FROM="alerts@real-domain.io",
            EMAIL_LINK_TRACKING_REVIEWED="true", REDIS_URL="")


def test_readiness_recognises_brevo_and_hides_the_key(monkeypatch):
    code, problems, text = ready_problems(monkeypatch, **GOOD)
    assert "email_provider_mock_in_production" not in problems and "brevo_api_key_missing" not in problems
    assert "brevo_link_tracking_not_reviewed" not in problems and "email_from_is_placeholder" not in problems
    assert KEY not in text and '"provider":"brevo"' in text.replace(" ", "")


@pytest.mark.parametrize("override,problem", [
    ({"BREVO_API_KEY": ""}, "brevo_api_key_missing"),
    ({"EMAIL_FROM": "alerts@breachalert.example"}, "email_from_is_placeholder"),
    ({"EMAIL_LINK_TRACKING_REVIEWED": "false"}, "brevo_link_tracking_not_reviewed"),
    ({"EMAIL_PROVIDER": "sendgrid"}, "email_provider_unknown"),
])
def test_readiness_flags_each_brevo_misconfiguration(monkeypatch, override, problem):
    code, problems, _ = ready_problems(monkeypatch, **{**GOOD, **override})
    assert code == 503 and problem in problems


def test_tracking_review_is_only_required_in_production(monkeypatch):
    _, problems, _ = ready_problems(monkeypatch, **{**GOOD, "ENV": "development", "EMAIL_LINK_TRACKING_REVIEWED": "false"})
    assert "brevo_link_tracking_not_reviewed" not in problems
