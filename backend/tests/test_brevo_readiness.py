"""Production readiness for Brevo mail: the link-tracking decision must be recorded, complete, current and consistent."""

from datetime import date, timedelta

import pytest
from fastapi.testclient import TestClient

from authkit import make_app
from backend.app.core import email_policy
from backend.app.core.config import Settings

KEY = "xkeysib-super-secret-test-key-0123456789"
HOST = "app.breachalert.io"
TODAY = date(2026, 12, 22)
D = (TODAY - timedelta(days=10)).isoformat()


def settings(**kw):
    base = dict(_env_file=None, frontend_url=f"https://{HOST}", email_provider="brevo", brevo_api_key=KEY, app_env="production",
                email_tracking_decision="risk_accepted", email_tracking_decided_by="Dana Whitfield (CISO)",
                email_tracking_decided_on=D, email_tracking_reference="SEC-142")
    base.update(kw)
    return Settings(**base)


def probs(**kw):
    return email_policy.tracking_problems(settings(**kw), today=TODAY)


# ------------------------------------------------------------------ the decision itself
def test_a_complete_risk_acceptance_passes():
    assert probs() == []


def test_a_complete_provider_disabled_decision_with_observed_evidence_passes():
    assert probs(email_tracking_decision="disabled_by_provider", email_tracking_observed_link_host=HOST) == []
    assert probs(email_tracking_decision="disabled_by_provider", email_tracking_observed_link_host=HOST.upper()) == []


@pytest.mark.parametrize("kw,expected", [
    ({"email_tracking_decision": None}, "brevo_tracking_decision_missing"),
    ({"email_tracking_decision": ""}, "brevo_tracking_decision_missing"),
    ({"email_tracking_decision": "true"}, "brevo_tracking_decision_invalid"),
    ({"email_tracking_decision": "reviewed"}, "brevo_tracking_decision_invalid"),
    ({"email_tracking_decided_by": None}, "brevo_tracking_decision_incomplete"),
    ({"email_tracking_decided_by": "todo"}, "brevo_tracking_decision_incomplete"),
    ({"email_tracking_decided_by": "ok"}, "brevo_tracking_decision_incomplete"),
    ({"email_tracking_decided_by": "xxxxx"}, "brevo_tracking_decision_incomplete"),
    ({"email_tracking_reference": None}, "brevo_tracking_decision_incomplete"),
    ({"email_tracking_reference": "n/a"}, "brevo_tracking_decision_incomplete"),
    ({"email_tracking_reference": "123"}, "brevo_tracking_decision_incomplete"),
    ({"email_tracking_decided_on": None}, "brevo_tracking_decision_date_invalid"),
    ({"email_tracking_decided_on": "yesterday"}, "brevo_tracking_decision_date_invalid"),
    ({"email_tracking_decided_on": "22/12/2026"}, "brevo_tracking_decision_date_invalid"),
    ({"email_tracking_decided_on": (TODAY + timedelta(days=2)).isoformat()}, "brevo_tracking_decision_date_in_future"),
    ({"email_tracking_decided_on": (TODAY - timedelta(days=181)).isoformat()}, "brevo_tracking_decision_expired"),
    ({"email_tracking_decision": "disabled_by_provider"}, "brevo_tracking_evidence_mismatch"),
    ({"email_tracking_decision": "disabled_by_provider", "email_tracking_observed_link_host": "r.brevo-links.example"}, "brevo_tracking_evidence_mismatch"),
    ({"email_tracking_decision": "disabled_by_provider", "email_tracking_observed_link_host": f"https://{HOST}/x"}, "brevo_tracking_evidence_mismatch"),
    ({"password_reset_ttl_minutes": 120}, "brevo_tracking_risk_accepted_with_long_token_ttl"),
    ({"email_verification_ttl_hours": 72}, "brevo_tracking_risk_accepted_with_long_token_ttl"),
])
def test_incomplete_or_inconsistent_decisions_are_rejected(kw, expected):
    assert expected in probs(**kw)


def test_decisions_expire_after_180_days_exactly():
    assert probs(email_tracking_decided_on=(TODAY - timedelta(days=180)).isoformat()) == []
    assert "brevo_tracking_decision_expired" in probs(email_tracking_decided_on=(TODAY - timedelta(days=181)).isoformat())


def test_a_decision_dated_tomorrow_in_utc_is_tolerated_for_operators_ahead_of_utc():
    assert probs(email_tracking_decided_on=(TODAY + timedelta(days=1)).isoformat()) == []


def test_long_token_lifetimes_only_matter_for_an_accepted_risk():
    long_ttl = dict(password_reset_ttl_minutes=120, email_verification_ttl_hours=72)
    assert probs(email_tracking_decision="disabled_by_provider", email_tracking_observed_link_host=HOST, **long_ttl) == []


def test_the_old_boolean_flag_is_gone_and_does_nothing(monkeypatch):
    assert "email_link_tracking_reviewed" not in Settings.model_fields
    monkeypatch.setenv("BREACHALERT_EMAIL_LINK_TRACKING_REVIEWED", "true")
    s = Settings(_env_file=None, frontend_url=f"https://{HOST}", email_provider="brevo", brevo_api_key=KEY, app_env="production")
    assert email_policy.tracking_problems(s, today=TODAY) == ["brevo_tracking_decision_missing"]


# ------------------------------------------------------------------ /ready
OK_ENV = dict(ENV="production", EMAIL_PROVIDER="brevo", BREVO_API_KEY=KEY, EMAIL_FROM="alerts@breachalert.io", FRONTEND_URL=f"https://{HOST}",
              EMAIL_TRACKING_DECISION="risk_accepted", EMAIL_TRACKING_DECIDED_BY="Dana Whitfield (CISO)",
              EMAIL_TRACKING_DECIDED_ON=date.today().isoformat(), EMAIL_TRACKING_REFERENCE="SEC-142", REDIS_URL="")


def ready(monkeypatch, **env):
    app, _ = make_app(monkeypatch, "database", **{**OK_ENV, **env})
    r = TestClient(app).get("/ready")
    return r.status_code, r.json(), r.text


def test_ready_has_no_email_problems_with_a_complete_decision_and_discloses_no_names_or_key(monkeypatch):
    code, j, text = ready(monkeypatch)
    email_problems = [p for p in j["problems"] if "brevo" in p or "email" in p or "frontend" in p]
    assert email_problems == []
    assert j["email"]["tracking"]["decision"] == "risk_accepted" and 179 <= j["email"]["tracking"]["expires_in_days"] <= 181
    for secret in (KEY, "Dana", "SEC-142"):
        assert secret not in text


@pytest.mark.parametrize("override,problem", [
    ({"EMAIL_TRACKING_DECISION": ""}, "brevo_tracking_decision_missing"),
    ({"EMAIL_TRACKING_DECIDED_BY": "todo"}, "brevo_tracking_decision_incomplete"),
    ({"EMAIL_TRACKING_DECIDED_ON": "2020-01-01"}, "brevo_tracking_decision_expired"),
    ({"EMAIL_TRACKING_DECISION": "disabled_by_provider"}, "brevo_tracking_evidence_mismatch"),
    ({"BREVO_API_KEY": ""}, "brevo_api_key_missing"),
    ({"EMAIL_FROM": "alerts@breachalert.example"}, "email_from_is_placeholder"),
    ({"EMAIL_FROM": "not-an-address"}, "email_from_invalid"),
    ({"EMAIL_PROVIDER": "sendgrid"}, "email_provider_unknown"),
    ({"FRONTEND_URL": "http://app.breachalert.io"}, "frontend_url_not_public_https"),
    ({"FRONTEND_URL": "https://localhost:3000"}, "frontend_url_not_public_https"),
])
def test_ready_is_503_for_each_misconfiguration(monkeypatch, override, problem):
    code, j, _ = ready(monkeypatch, **override)
    assert code == 503 and problem in j["problems"]


def test_setting_the_old_flag_does_not_make_production_ready(monkeypatch):
    code, j, _ = ready(monkeypatch, EMAIL_TRACKING_DECISION="", EMAIL_LINK_TRACKING_REVIEWED="true")
    assert code == 503 and "brevo_tracking_decision_missing" in j["problems"]


def test_development_needs_no_decision_but_still_validates_the_sender_address(monkeypatch):
    code, j, _ = ready(monkeypatch, ENV="development", EMAIL_TRACKING_DECISION="", FRONTEND_URL="http://localhost:3000")
    assert not [p for p in j["problems"] if "tracking" in p or "frontend" in p]
    _, j, _ = ready(monkeypatch, ENV="development", EMAIL_FROM="broken")
    assert "email_from_invalid" in j["problems"]


def test_startup_logs_the_decision_for_the_record_and_lists_only_codes_when_rejected(monkeypatch, applogs):
    import logging
    from backend.app.main import _log_startup_state
    make_app(monkeypatch, "database", **OK_ENV)
    with applogs.at_level(logging.INFO):
        _log_startup_state()
    assert "link-tracking decision: risk_accepted by Dana Whitfield (CISO)" in applogs.text and "SEC-142" in applogs.text
    assert KEY not in applogs.text
    make_app(monkeypatch, "database", **{**OK_ENV, "EMAIL_TRACKING_DECIDED_BY": "todo"})
    with applogs.at_level(logging.INFO):
        _log_startup_state()
    assert "not acceptable for production: brevo_tracking_decision_incomplete" in applogs.text and KEY not in applogs.text
