"""Milestone 6: HIBP adapter + Pwned Passwords, using mocked HTTP only (no network)."""

import hashlib
import logging
import sys
from email.utils import format_datetime
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import httpx
import pytest

from backend.app.providers import HibpProvider, LookupOutcome as O, LookupRequest
from backend.app.providers.disclosure import HIBP_ATTRIBUTION, HIBP_EMAIL_SHARING_DISCLOSURE
from backend.app.providers.pwned_passwords import PasswordCheckOutcome as P, PwnedPasswordsClient, sha1_hex
from backend.app.services.monitoring import run_scan
from starter.core import parse_watch

KEY = "0123456789abcdef0123456789abcdef"
EMAIL = "alex+tag@example.test"
BREACH = {"Name": "FictionalNotes", "Title": "Fictional Notes", "BreachDate": "2026-02-01",
          "AddedDate": "2026-03-01T10:00:00Z", "PwnCount": 5, "IsVerified": True,
          "DataClasses": ["Email addresses", "Passwords", "Passwords"]}


def make(handler, key=KEY, **kw):
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return HibpProvider(key, "BreachAlertTest/1.0 (test)", client=client, simulated=True, **kw)


def req(consent=True, email=EMAIL):
    return LookupRequest("a1", email, consent_to_share_email=consent)


def json_resp(data, status=200, **headers):
    return httpx.Response(status, json=data, headers=headers)


def test_request_shape_headers_and_encoding():
    seen = {}

    def handler(r):
        seen["r"] = r
        return json_resp([BREACH])

    res = make(handler).lookup(req())
    r = seen["r"]
    assert r.method == "GET"
    assert r.url.raw_path.split(b"?")[0] == b"/api/v3/breachedAccount/alex%2Btag%40example.test"
    assert r.url.params["truncateResponse"] == "false"
    assert r.headers["hibp-api-key"] == KEY
    assert r.headers["user-agent"].startswith("BreachAlertTest")
    assert res.outcome is O.MATCH and res.http_status == 200
    (b,) = res.breaches
    assert (b.name, b.breach_date, b.added_date) == ("FictionalNotes", "2026-02-01", "2026-03-01T10:00:00Z")
    assert b.data_classes == ("Email addresses", "Passwords")  # deduped, extras dropped


def test_consent_required_and_no_http_call():
    def handler(r):
        raise AssertionError("must not call HIBP without consent")

    res = make(handler).lookup(req(consent=False))
    assert res.outcome is O.CONSENT_REQUIRED and not res.outcome.is_success and not res.outcome.is_retryable


def test_missing_key_is_unauthorized_without_http_call():
    def handler(r):
        raise AssertionError("no key, no call")

    assert make(handler, key=None).lookup(req()).outcome is O.UNAUTHORIZED
    assert make(handler, key="  ").lookup(req()).outcome is O.UNAUTHORIZED


@pytest.mark.parametrize("status,outcome", [
    (400, O.BAD_REQUEST), (401, O.UNAUTHORIZED), (403, O.FORBIDDEN), (503, O.UNAVAILABLE),
    (500, O.UPSTREAM_ERROR), (502, O.UPSTREAM_ERROR), (418, O.UPSTREAM_ERROR),
])
def test_status_mapping(status, outcome):
    res = make(lambda r: httpx.Response(status, text="boom")).lookup(req())
    assert res.outcome is outcome and res.http_status == status


def test_404_is_no_match_with_caveat():
    res = make(lambda r: httpx.Response(404)).lookup(req())
    assert res.outcome is O.NO_MATCH and "not proof" in res.detail and res.breaches == ()


def test_429_retry_after_seconds_date_missing_and_clamped():
    assert make(lambda r: httpx.Response(429, headers={"Retry-After": "17"})).lookup(req()).retry_after_seconds == 17
    assert make(lambda r: httpx.Response(429)).lookup(req()).retry_after_seconds == 60  # default
    assert make(lambda r: httpx.Response(429), default_retry_after_seconds=5).lookup(req()).retry_after_seconds == 5
    assert make(lambda r: httpx.Response(429, headers={"Retry-After": "999999"})).lookup(req()).retry_after_seconds == 3600
    assert make(lambda r: httpx.Response(429, headers={"Retry-After": "junk"})).lookup(req()).retry_after_seconds == 60
    when = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=120), usegmt=True)
    got = make(lambda r: httpx.Response(429, headers={"Retry-After": when})).lookup(req())
    assert got.outcome is O.RATE_LIMITED and 100 <= got.retry_after_seconds <= 121


def test_timeout_and_transport_errors_are_distinct_and_do_not_leak_email():
    def to(r):
        raise httpx.ReadTimeout("timed out", request=r)

    def conn(r):
        raise httpx.ConnectError(f"cannot connect to {r.url}", request=r)

    t, c = make(to).lookup(req()), make(conn).lookup(req())
    assert t.outcome is O.TIMEOUT and c.outcome is O.UPSTREAM_ERROR
    assert "example.test" not in c.detail and "alex" not in c.detail


@pytest.mark.parametrize("resp", [
    httpx.Response(200, text="<html>", headers={"content-type": "text/html"}),
    httpx.Response(200, text="not json", headers={"content-type": "application/json"}),
    httpx.Response(200, json={"Name": "x"}),
    httpx.Response(200, json=["FictionalNotes"]),
    httpx.Response(200, json=[{"Title": "no name"}]),
    httpx.Response(200, json=[{"Name": "X", "DataClasses": "Passwords"}]),
    httpx.Response(200, json=[{"Name": "X", "BreachDate": 2026}]),
])
def test_malformed_200(resp):
    assert make(lambda r: resp).lookup(req()).outcome is O.MALFORMED


def test_200_empty_list_is_no_match_and_content_type_params_ok():
    res = make(lambda r: httpx.Response(200, json=[], headers={"content-type": "application/json; charset=utf-8"})).lookup(req())
    assert res.outcome is O.NO_MATCH


def test_key_and_email_never_in_details_repr_or_logs(caplog):
    caplog.set_level(logging.DEBUG)
    p = make(lambda r: httpx.Response(401, text=f"bad key {KEY} for {EMAIL}"))
    res = p.lookup(req())
    blob = repr(p) + repr(res) + caplog.text
    assert KEY not in blob and EMAIL not in blob and "example.test" not in blob


def test_does_not_follow_redirects_to_other_hosts():
    calls = []

    def handler(r):
        calls.append(str(r.url.host))
        return httpx.Response(302, headers={"location": "https://evil.test/x"})

    res = HibpProvider(KEY, "ua", client=httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)).lookup(req())
    assert calls == ["haveibeenpwned.com"] and res.outcome is O.UPSTREAM_ERROR


def test_simulated_flag_distinguishes_mocked_from_real():
    handler = lambda r: json_resp([BREACH])
    assert make(handler).lookup(req()).simulated is True
    real = HibpProvider(KEY, "ua", client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert real.lookup(req()).simulated is False  # flag comes from construction, never inferred


def test_from_settings_reads_env_config():
    class S:
        hibp_api_key = KEY
        hibp_user_agent = "UA/1"
        hibp_base_url = "https://example.test/api/v3/"
        hibp_timeout_seconds = 3.0
        hibp_default_retry_after_seconds = 9

    seen = {}

    def handler(r):
        seen["url"] = str(r.url)
        return httpx.Response(429)

    res = HibpProvider.from_settings(S(), client=httpx.Client(transport=httpx.MockTransport(handler))).lookup(req())
    assert seen["url"].startswith("https://example.test/api/v3/breachedAccount/") and res.retry_after_seconds == 9


def test_monitoring_service_consent_and_failure_preserve_exposure():
    watch = parse_watch({"id": "a1", "user_id": "u1", "email": EMAIL, "verified": True})
    ok = run_scan(make(lambda r: json_resp([BREACH])), watch, now="2026-12-20T00:00:00Z", consent_to_share_email=True)
    assert [e.breach_name for e in ok.scan.new_exposures] == ["FictionalNotes"] and ok.simulated
    nc = run_scan(make(lambda r: json_resp([BREACH])), watch)
    assert nc.outcome is O.CONSENT_REQUIRED and nc.scan.new_exposures == []
    down = run_scan(make(lambda r: httpx.Response(503)), watch, ok.scan.new_exposures, consent_to_share_email=True)
    assert down.scan.status == "service_unavailable"


def test_disclosure_and_attribution_text():
    assert "full email address" in HIBP_EMAIL_SHARING_DISCLOSURE and "not anonymous" in HIBP_EMAIL_SHARING_DISCLOSURE
    assert HIBP_ATTRIBUTION["url"] == "https://haveibeenpwned.com" and "CC BY 4.0" in HIBP_ATTRIBUTION["text"]


# --- Pwned Passwords ------------------------------------------------------------

def pp(handler):
    return PwnedPasswordsClient(client=httpx.Client(transport=httpx.MockTransport(handler)), simulated=True)


def test_password_range_only_prefix_sent_and_match_found():
    pw = "correct horse battery staple"
    h = hashlib.sha1(pw.encode()).hexdigest().upper()
    seen = {}

    def handler(r):
        seen["r"] = r
        return httpx.Response(200, text=f"0018A45C4D1DEF81644B54AB7F969B88D65:0\n{h[5:]}:42\nFFFFF00000000000000000000000000000A:3\n")

    res = pp(handler).check_password(pw)
    r = seen["r"]
    assert r.url.path == f"/range/{h[:5]}" and r.headers["add-padding"] == "true"
    assert h[5:] not in str(r.url) and pw not in str(r.url) and not r.content
    assert res.outcome is P.PWNED and res.count == 42 and res.simulated


def test_password_padding_zero_count_is_not_a_match():
    h = sha1_hex("whatever")
    res = pp(lambda r: httpx.Response(200, text=f"{h[5:]}:0\nAAAAA:2")).check_sha1(h)
    assert res.outcome is P.NOT_FOUND


def test_password_errors_are_not_reported_as_safe():
    h = sha1_hex("x")
    assert pp(lambda r: httpx.Response(503)).check_sha1(h).outcome is P.ERROR
    assert pp(lambda r: httpx.Response(200, text=f"{h[5:]}:abc")).check_sha1(h).outcome is P.ERROR

    def boom(r):
        raise httpx.ConnectError("x", request=r)

    assert pp(boom).check_sha1(h).outcome is P.ERROR
    for bad in ("", "short", "z" * 40, None):
        assert pp(lambda r: httpx.Response(200, text="")).check_sha1(bad).outcome is P.ERROR


def test_password_never_in_result_or_logs(caplog):
    caplog.set_level(logging.DEBUG)
    pw = "S3cret-Passw0rd!"
    res = pp(lambda r: httpx.Response(200, text="")).check_password(pw)
    assert pw not in repr(res) + caplog.text
