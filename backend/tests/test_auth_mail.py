"""Account mail through the real SendGrid adapter over a mocked transport: request shape, links, retries,
failure handling and secret hygiene. This verifies OUR side of the integration; it does not prove SendGrid delivers
(that needs a real key: `python -m backend.app.dev_tools mail-check you@example.com`)."""

import logging
import re

import httpx
import pytest
from fastapi.testclient import TestClient

from authkit import API, EMAIL, PW, confirm, login, make_app, reg
from backend.app.notifications import auth_mail
from backend.app.notifications.senders import MockSender, SendGridSender, build_senders

KEY = "SG.super-secret-test-key-0123456789"
FROM = "alerts@breachalert.example"
LINK = re.compile(r"https?://[^\s]+\?token=([A-Za-z0-9_\-]+)")


class FakeSendGrid:
    def __init__(self, *statuses, exc=None):
        self.requests, self.statuses, self.exc = [], list(statuses), exc

    def handler(self, request):
        self.requests.append(request)
        if self.exc:
            raise self.exc("simulated", request=request)
        return httpx.Response(self.statuses.pop(0) if self.statuses else 202)

    def sender(self):
        return SendGridSender(KEY, FROM, client=httpx.Client(transport=httpx.MockTransport(self.handler)))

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
    return LINK.search(body["content"][0]["value"]).group(1)


# ------------------------------------------------------------------ what we send
def test_registration_confirmation_reset_and_notice_use_the_documented_sendgrid_request(monkeypatch):
    sg = FakeSendGrid()
    app, _ = app_with(monkeypatch, sg)
    t = reg(app).json()["dev_verification_token"]
    (r,) = sg.requests
    assert (r.method, str(r.url)) == ("POST", "https://api.sendgrid.com/v3/mail/send")
    assert r.headers["authorization"] == f"Bearer {KEY}" and r.headers["content-type"] == "application/json"
    b = sg.bodies()[0]
    assert b["personalizations"] == [{"to": [{"email": EMAIL}]}] and b["from"] == {"email": FROM}
    assert b["subject"].startswith("Confirm") and b["content"][0]["type"] == "text/plain"
    assert token_in(b) == t                                   # the mailed link is the real, working token
    assert b["tracking_settings"]["click_tracking"]["enable"] is False   # tokens must not pass through a tracking redirector
    assert confirm(app, token_in(b)).status_code == 204
    # password reset, using only what the mail contains
    TestClient(app).post(f"{API}/password-reset/request", json={"email": EMAIL})
    reset = sg.bodies()[-1]
    assert reset["subject"].startswith("Reset") and "/reset-password?token=" in reset["content"][0]["value"]
    new_pw = "another-unusual-passphrase-7"
    assert TestClient(app).post(f"{API}/password-reset/confirm", json={"token": token_in(reset), "new_password": new_pw}).status_code == 204
    assert sg.bodies()[-1]["subject"].startswith("Your BreachAlert password was changed")
    assert login(app, pw=new_pw).status_code == 200


def test_existing_address_gets_the_notice_and_unknown_address_gets_nothing(monkeypatch):
    sg = FakeSendGrid()
    app, _ = app_with(monkeypatch, sg)
    reg(app)
    confirm(app, token_in(sg.bodies()[0]))
    sg.requests.clear()
    reg(app)                                                   # already registered
    TestClient(app).post(f"{API}/password-reset/request", json={"email": "ghost@example.test"})
    assert [b["subject"] for b in sg.bodies()] == ["You already have a BreachAlert account"]


# ------------------------------------------------------------------ failures
def test_transient_failures_are_retried_then_succeed(monkeypatch, applogs):
    sg = FakeSendGrid(429, 503, 202)
    app, _ = app_with(monkeypatch, sg)
    with applogs.at_level(logging.INFO, logger="breachalert.auth_mail"):
        assert reg(app).status_code == 202
    assert len(sg.requests) == 3 and "sent" in applogs.text and auth_mail.health()["consecutive_failures"] == 0


def test_persistent_outage_is_logged_visibly_without_breaking_the_response(monkeypatch, applogs):
    sg = FakeSendGrid(*[503] * 10)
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
    sg = FakeSendGrid(401)
    app, _ = app_with(monkeypatch, sg)
    with applogs.at_level(logging.INFO, logger="breachalert.auth_mail"):
        reg(app)
    assert len(sg.requests) == 1                               # a bad key will not fix itself
    assert "rejected credentials or sender (401)" in applogs.text and KEY not in applogs.text


def test_health_degrades_after_repeated_failures_and_recovers(monkeypatch):
    sg = FakeSendGrid(*[403] * 3)
    app, _ = app_with(monkeypatch, sg)
    for i in range(3):
        reg(app, f"user{i}@example.test")
    assert auth_mail.health()["status"] == "degraded"
    reg(app, "later@example.test")                              # provider answers 202 again
    assert auth_mail.health() == {"status": "ok", "consecutive_failures": 0}


@pytest.mark.parametrize("exc", [httpx.ConnectTimeout, httpx.ConnectError])
def test_timeouts_and_network_errors_are_retryable_and_leak_nothing(monkeypatch, applogs, exc):
    sg = FakeSendGrid(exc=exc)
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
    s = SendGridSender(KEY, FROM)
    assert KEY not in repr(s) and KEY not in str(vars(s).get("_client", ""))
    r = FakeSendGrid(401, 500).sender().send(__import__("backend.app.notifications.base", fromlist=["Message"]).Message("email", EMAIL, "b", "k", "s"))
    assert KEY not in (r.error or "") and EMAIL not in (r.error or "")


def test_sendgrid_provider_requires_a_key_and_never_falls_back_to_mock(monkeypatch):
    app, _ = make_app(monkeypatch, EMAIL_PROVIDER="sendgrid", SENDGRID_API_KEY="")
    from backend.app.core import config
    with pytest.raises(ValueError, match="SENDGRID_API_KEY"):
        build_senders(config.get_settings())
    monkeypatch.setenv("BREACHALERT_EMAIL_PROVIDER", "carrier-pigeon")
    config.get_settings.cache_clear()
    with pytest.raises(ValueError):
        build_senders(config.get_settings())


def test_sendgrid_selected_by_config_builds_the_real_adapter(monkeypatch):
    make_app(monkeypatch, EMAIL_PROVIDER="sendgrid", SENDGRID_API_KEY=KEY, EMAIL_FROM=FROM)
    from backend.app.core import config
    assert isinstance(build_senders(config.get_settings())["email"], SendGridSender)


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
    sg = FakeSendGrid(401)
    monkeypatch.setenv("BREACHALERT_EMAIL_PROVIDER", "sendgrid")
    monkeypatch.setenv("BREACHALERT_SENDGRID_API_KEY", KEY)
    monkeypatch.setattr(sys, "argv", ["dev_tools", "mail-check", "me@example.test"])
    mock_client = httpx.Client(transport=httpx.MockTransport(sg.handler))
    real_init = SendGridSender.__init__
    monkeypatch.setattr(SendGridSender, "__init__", lambda self, k, f, client=None: real_init(self, k, f, client=mock_client))
    config.get_settings.cache_clear()
    with pytest.raises(SystemExit) as e:
        dev_tools.mail_check()
    assert "NOT accepted" in str(e.value) and KEY not in str(e.value) and "me@example.test" not in str(e.value)
