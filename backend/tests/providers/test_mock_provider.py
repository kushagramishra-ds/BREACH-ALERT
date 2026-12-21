"""Milestone 5 provider contract tests (offline, deterministic)."""

import sys
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from backend.app.providers import (
    BreachProvider, LookupOutcome as O, LookupRequest, MockProvider, get_provider,
)
from backend.app.providers.mock import interpret_envelope
from backend.app.services.monitoring import run_scan
from starter.core import Exposure, load_fixture, parse_watch

BREACH = {"Name": "FictionalNotes", "BreachDate": "2026-02-01",
          "AddedDate": "2026-03-01", "DataClasses": ["Email addresses", "Passwords"]}
NOW = "2026-12-17T00:00:00Z"


def req(wid="a1"):
    return LookupRequest(watch_id=wid, email="alex@example.test")


@pytest.fixture
def watches():
    return {w["id"]: parse_watch(w) for w in load_fixture("fixtures/watched_emails.json")}


# --- every supplied fixture status -------------------------------------------

def test_fixture_200_maps_to_normalized_breach():
    r = interpret_envelope(load_fixture("fixtures/provider_responses.json")[0])
    assert r.outcome is O.MATCH and r.http_status == 200
    (b,) = r.breaches
    assert (b.name, b.breach_date, b.added_date) == ("FictionalNotes", "2026-02-01", "2026-03-01")
    assert b.data_classes == ("Email addresses", "Passwords")


def test_fixture_404_is_no_match_not_error():
    r = interpret_envelope(load_fixture("fixtures/provider_responses.json")[1])
    assert r.outcome is O.NO_MATCH and r.outcome.is_success and r.breaches == ()
    assert "not proof" in r.detail


def test_fixture_429_carries_retry_after():
    r = interpret_envelope(load_fixture("fixtures/provider_responses.json")[2])
    assert r.outcome is O.RATE_LIMITED and r.retry_after_seconds == 60
    assert r.outcome.is_retryable


def test_fixture_503_is_unavailable():
    r = interpret_envelope(load_fixture("fixtures/provider_responses.json")[3])
    assert r.outcome is O.UNAVAILABLE and r.outcome.is_retryable


# --- distinct failure states --------------------------------------------------

@pytest.mark.parametrize("status,outcome", [
    (400, O.BAD_REQUEST), (401, O.UNAUTHORIZED), (403, O.FORBIDDEN),
    (500, O.UPSTREAM_ERROR), (502, O.UPSTREAM_ERROR), (418, O.UPSTREAM_ERROR),
])
def test_other_statuses_are_distinct_failures(status, outcome):
    r = interpret_envelope({"email_id": "a1", "http_status": status})
    assert r.outcome is outcome and not r.outcome.is_success


def test_auth_failures_are_not_retryable():
    assert not O.UNAUTHORIZED.is_retryable and not O.FORBIDDEN.is_retryable


def test_timeout_is_distinct():
    r = interpret_envelope({"email_id": "a1", "simulate_timeout": True})
    assert r.outcome is O.TIMEOUT and r.outcome.is_retryable


@pytest.mark.parametrize("env", [
    None, [], "x",
    {"email_id": "a1"},
    {"email_id": "a1", "http_status": "200"},
    {"email_id": "a1", "http_status": True},
    {"email_id": "a1", "http_status": 200},
    {"email_id": "a1", "http_status": 200, "breaches": "nope"},
    {"email_id": "a1", "http_status": 200, "breaches": [{"BreachDate": "2026-01-01"}]},
    {"email_id": "a1", "http_status": 200, "breaches": [{"Name": "X", "DataClasses": "Passwords"}]},
    {"email_id": "a1", "http_status": 200, "breaches": [{"Name": "X", "BreachDate": 2026}]},
    {"email_id": "a1", "http_status": 429},
    {"email_id": "a1", "http_status": 429, "retry_after_seconds": -1},
])
def test_malformed_envelopes(env):
    assert interpret_envelope(env).outcome is O.MALFORMED


def test_200_empty_list_is_no_match_and_extra_fields_tolerated():
    assert interpret_envelope({"http_status": 200, "breaches": []}).outcome is O.NO_MATCH
    r = interpret_envelope({"http_status": 200, "breaches": [{**BREACH, "IsVerified": True}, BREACH]})
    assert r.outcome is O.MATCH and len(r.breaches) == 1  # duplicates collapsed


def test_failures_never_expose_email_in_detail():
    for env in ({"http_status": 401}, {"http_status": 500}, {"http_status": 200, "breaches": [{}]}):
        assert "@" not in interpret_envelope(env).detail


# --- scripted provider ---------------------------------------------------------

def test_mock_provider_satisfies_interface_and_scripts_in_order():
    p = MockProvider.from_fixture()
    assert isinstance(p, BreachProvider)
    seq = [p.lookup(req()).outcome for _ in range(4)]
    assert seq == [O.MATCH, O.RATE_LIMITED, O.UNAVAILABLE, O.UNAVAILABLE]  # last repeats
    assert p.lookup(req("a2")).outcome is O.NO_MATCH
    assert p.lookup(req("unknown")).outcome is O.NO_MATCH


def test_factory():
    assert isinstance(get_provider("mock"), MockProvider)
    assert get_provider("hibp").name == "hibp"
    with pytest.raises(ValueError):
        get_provider("crawler")


# --- monitoring service uses only the interface -------------------------------

def test_monitoring_scan_creates_exposure_then_failures_keep_it(watches):
    p = MockProvider.from_fixture()
    first = run_scan(p, watches["a1"], now=NOW)
    assert first.scan.status == "scanned" and first.outcome is O.MATCH
    assert [e.breach_name for e in first.scan.new_exposures] == ["FictionalNotes"]
    assert first.scan.new_exposures[0].first_seen_at == NOW  # not provider date

    known = first.scan.new_exposures
    limited = run_scan(p, watches["a1"], known)
    assert limited.scan.status == "rate_limited" and limited.scan.retry_after_seconds == 60
    assert limited.scan.new_exposures == []
    down = run_scan(p, watches["a1"], known)
    assert down.scan.status == "service_unavailable"


def test_monitoring_duplicate_match_is_not_new(watches):
    p = MockProvider([{"email_id": "a1", "http_status": 200, "breaches": [BREACH]}])
    known = [Exposure("a1", "FictionalNotes", "2026-01-01T00:00:00Z")]
    s = run_scan(p, watches["a1"], known).scan
    assert s.new_exposures == [] and len(s.duplicate_exposures) == 1


def test_monitoring_skips_unverified_without_calling_provider(watches):
    class Boom:
        name = "boom"
        def lookup(self, request):
            raise AssertionError("provider must not be called")
    r = run_scan(Boom(), watches["a2"])
    assert r.scan.status == "skipped_unverified" and r.outcome is None


@pytest.mark.parametrize("status,outcome", [(401, O.UNAUTHORIZED), (403, O.FORBIDDEN), (500, O.UPSTREAM_ERROR)])
def test_monitoring_preserves_precise_failure(watches, status, outcome):
    p = MockProvider([{"email_id": "a1", "http_status": status}])
    r = run_scan(p, watches["a1"])
    assert r.scan.status == "error" and r.outcome is outcome and r.scan.new_exposures == []


def test_monitoring_timeout(watches):
    p = MockProvider([{"email_id": "a1", "simulate_timeout": True}])
    r = run_scan(p, watches["a1"])
    assert r.outcome is O.TIMEOUT and r.scan.status == "error"


def test_mock_results_are_flagged_simulated(watches):
    p = MockProvider.from_fixture()
    for _ in range(4):
        assert p.lookup(req()).simulated is True
    assert run_scan(MockProvider.from_fixture(), watches["a1"]).simulated is True
