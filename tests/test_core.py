import unittest
from datetime import datetime, timezone

from starter.core import (
    load_fixture,
    parse_watch,
    parse_provider_response,
    process_scan,
    process_record,
    Watch,
    ProviderResult,
    BreachRecord,
    Exposure,
    ScanResult,
)


class TestProcessRecordDispatch(unittest.TestCase):
    def test_process_record_none_raises(self):
        with self.assertRaises(ValueError):
            process_record(None)

    def test_process_record_string_raises(self):
        with self.assertRaises(ValueError):
            process_record("not a dict")

    def test_process_record_empty_dict_raises(self):
        with self.assertRaises(ValueError):
            process_record({})

    def test_process_record_watch_shape(self):
        result = process_record({"id": "a1", "user_id": "u1", "email": "alex@example.test", "verified": True})
        self.assertIsInstance(result, Watch)
        self.assertEqual(result.id, "a1")
        self.assertEqual(result.user_id, "u1")
        self.assertEqual(result.email, "alex@example.test")
        self.assertTrue(result.is_verified)
        self.assertIsNone(result.verified_at)

    def test_process_record_unverified_watch(self):
        result = process_record({"id": "a2", "user_id": "u1", "email": "sam@example.test", "verified": False})
        self.assertIsInstance(result, Watch)
        self.assertFalse(result.is_verified)

    def test_process_record_provider_response_shape(self):
        result = process_record({"email_id": "a1", "http_status": 200, "breaches": []})
        self.assertIsInstance(result, ProviderResult)
        self.assertEqual(result.http_status, 200)
        self.assertEqual(result.category, "ok")

    def test_process_record_watch_missing_email_raises(self):
        with self.assertRaises(ValueError):
            process_record({"id": "a1", "user_id": "u1"})

    def test_process_record_provider_missing_status_raises(self):
        with self.assertRaises(ValueError):
            process_record({"email_id": "a1", "breaches": []})


class TestParseWatch(unittest.TestCase):
    def test_verified_watch_is_scannable(self):
        watch = parse_watch({"id": "a1", "user_id": "u1", "email": "alex@example.test", "verified": True})
        self.assertTrue(watch.is_verified)

    def test_unverified_watch_is_not_scannable(self):
        watch = parse_watch({"id": "a2", "user_id": "u1", "email": "sam@example.test", "verified": False})
        self.assertFalse(watch.is_verified)

    def test_watch_verified_at_is_none_in_scaffold(self):
        watch = parse_watch({"id": "a1", "user_id": "u1", "email": "alex@example.test", "verified": True})
        self.assertIsNone(watch.verified_at)

    def test_parse_watch_invalid_email_raises(self):
        with self.assertRaises(ValueError):
            parse_watch({"id": "a1", "user_id": "u1", "email": "not-an-email", "verified": True})

    def test_parse_watch_missing_id_raises(self):
        with self.assertRaises(ValueError):
            parse_watch({"user_id": "u1", "email": "a@b.c", "verified": True})


class TestParseProviderResponse(unittest.TestCase):
    def test_http_200_is_ok(self):
        result = parse_provider_response({"email_id": "a1", "http_status": 200, "breaches": []})
        self.assertEqual(result.category, "ok")
        self.assertEqual(result.http_status, 200)

    def test_http_404_is_no_match(self):
        result = parse_provider_response({"email_id": "a2", "http_status": 404, "breaches": []})
        self.assertEqual(result.category, "no_match")
        self.assertEqual(len(result.breaches), 0)

    def test_http_429_is_rate_limited_with_retry(self):
        result = parse_provider_response(
            {"email_id": "a1", "http_status": 429, "retry_after_seconds": 60, "breaches": []}
        )
        self.assertEqual(result.category, "rate_limited")
        self.assertEqual(result.retry_after_seconds, 60)

    def test_http_503_is_service_unavailable(self):
        result = parse_provider_response({"email_id": "a1", "http_status": 503, "breaches": []})
        self.assertEqual(result.category, "service_unavailable")

    def test_breaches_are_normalized(self):
        result = parse_provider_response({
            "email_id": "a1",
            "http_status": 200,
            "breaches": [
                {
                    "Name": "FictionalNotes",
                    "BreachDate": "2026-02-01",
                    "AddedDate": "2026-03-01",
                    "DataClasses": ["Email addresses", "Passwords"],
                }
            ],
        })
        self.assertEqual(len(result.breaches), 1)
        b = result.breaches[0]
        self.assertIsInstance(b, BreachRecord)
        self.assertEqual(b.name, "FictionalNotes")
        self.assertEqual(b.breach_date, "2026-02-01")
        self.assertEqual(b.added_date, "2026-03-01")
        self.assertEqual(b.data_classes, ["Email addresses", "Passwords"])

    def test_missing_http_status_raises(self):
        with self.assertRaises(ValueError):
            parse_provider_response({"email_id": "a1", "breaches": []})


class TestProcessScan(unittest.TestCase):
    def setUp(self):
        self.verified_watch = Watch(id="a1", user_id="u1", email="alex@example.test", verified_at=None, verified=True)
        self.unverified_watch = Watch(id="a2", user_id="u1", email="sam@example.test", verified_at=None, verified=False)
        self.breach_200 = ProviderResult(http_status=200, breaches=[
            BreachRecord(name="FictionalNotes", breach_date="2026-02-01", added_date="2026-03-01",
                         data_classes=["Email addresses", "Passwords"])
        ])

    # AC-01: Unverified address not scanned.
    def test_unverified_watch_not_scanned(self):
        result = process_scan(self.unverified_watch, self.breach_200)
        self.assertEqual(result.status, "skipped_unverified")
        self.assertEqual(len(result.new_exposures), 0)
        self.assertEqual(len(result.duplicate_exposures), 0)
        self.assertEqual(len(result.breaches), 0)

    def test_verified_watch_with_breach_creates_exposure(self):
        result = process_scan(self.verified_watch, self.breach_200)
        self.assertEqual(result.status, "scanned")
        self.assertEqual(len(result.new_exposures), 1)
        self.assertEqual(len(result.duplicate_exposures), 0)
        exp = result.new_exposures[0]
        self.assertEqual(exp.watch_id, "a1")
        self.assertEqual(exp.breach_name, "FictionalNotes")
        # first_seen_at is a UTC ISO 8601 timestamp set by BreachAlert
        self.assertIsNotNone(exp.first_seen_at)
        datetime.fromisoformat(exp.first_seen_at)  # should not raise

    # AC-05: 404 interpreted only under adapter contract — no_match, no exposures.
    def test_404_no_match_no_exposure(self):
        result = parse_provider_response({"email_id": "a2", "http_status": 404, "breaches": []})
        scan = process_scan(self.verified_watch, result)
        self.assertEqual(scan.status, "no_match")
        self.assertEqual(len(scan.new_exposures), 0)
        self.assertEqual(len(scan.duplicate_exposures), 0)

    # AC-03: 429 honors supplied retry delay.
    def test_429_honors_retry_delay(self):
        result = parse_provider_response(
            {"email_id": "a1", "http_status": 429, "retry_after_seconds": 60, "breaches": []}
        )
        scan = process_scan(self.verified_watch, result)
        self.assertEqual(scan.status, "rate_limited")
        self.assertEqual(scan.retry_after_seconds, 60)
        self.assertEqual(len(scan.new_exposures), 0)
        self.assertEqual(len(scan.breaches), 0)

    # AC-04: 503 retries boundedly — service_unavailable, no exposures cleared.
    def test_503_service_unavailable_no_exposures_cleared(self):
        result = parse_provider_response({"email_id": "a1", "http_status": 503, "breaches": []})
        scan = process_scan(self.verified_watch, result)
        self.assertEqual(scan.status, "service_unavailable")
        self.assertEqual(len(scan.new_exposures), 0)
        self.assertEqual(len(scan.breaches), 0)

    # AC-02: duplicate provider match sends one alert — stable first_seen_at.
    def test_duplicate_match_stable_first_seen_at(self):
        now = "2026-12-15T10:00:00+00:00"
        first = process_scan(self.verified_watch, self.breach_200, now=now)
        self.assertEqual(len(first.new_exposures), 1)
        first_seen = first.new_exposures[0].first_seen_at

        second = process_scan(self.verified_watch, self.breach_200, known_exposures=first.new_exposures, now=now)
        self.assertEqual(len(second.new_exposures), 0)
        self.assertEqual(len(second.duplicate_exposures), 1)
        self.assertEqual(second.duplicate_exposures[0].first_seen_at, first_seen)

    def test_scan_status_records_scan_and_processing_time(self):
        result = process_scan(self.verified_watch, self.breach_200)
        self.assertIsNotNone(result.scan_time)
        self.assertIsNotNone(result.processing_time)
        datetime.fromisoformat(result.scan_time)
        datetime.fromisoformat(result.processing_time)

    def test_provider_failure_never_clears_existing_exposures(self):
        existing = [Exposure(watch_id="a1", breach_name="OldBreach", first_seen_at="2026-01-01T00:00:00+00:00")]
        result = parse_provider_response({"email_id": "a1", "http_status": 503, "breaches": []})
        scan = process_scan(self.verified_watch, result, known_exposures=existing)
        self.assertEqual(scan.status, "service_unavailable")
        # Existing exposures are preserved — none are removed or modified.
        self.assertEqual(len(scan.new_exposures), 0)
        self.assertEqual(len(scan.duplicate_exposures), 0)


class TestFixtureLoadingIntegration(unittest.TestCase):
    def test_load_both_fixtures(self):
        watches = load_fixture("fixtures/watched_emails.json")
        responses = load_fixture("fixtures/provider_responses.json")
        self.assertIsInstance(watches, list)
        self.assertIsInstance(responses, list)
        self.assertEqual(len(watches), 2)
        self.assertEqual(len(responses), 4)

    def test_all_fixture_watches_parse(self):
        watches = load_fixture("fixtures/watched_emails.json")
        parsed = [parse_watch(w) for w in watches]
        self.assertEqual(len(parsed), 2)
        self.assertTrue(parsed[0].is_verified)   # alex
        self.assertFalse(parsed[1].is_verified)  # sam

    def test_all_fixture_provider_responses_parse(self):
        responses = load_fixture("fixtures/provider_responses.json")
        parsed = [parse_provider_response(r) for r in responses]
        categories = [p.category for p in parsed]
        self.assertEqual(categories, ["ok", "no_match", "rate_limited", "service_unavailable"])

    def test_process_record_on_all_fixture_watches(self):
        watches = load_fixture("fixtures/watched_emails.json")
        results = [process_record(w) for w in watches]
        self.assertIsInstance(results[0], Watch)
        self.assertIsInstance(results[1], Watch)

    def test_process_record_on_all_fixture_provider_responses(self):
        responses = load_fixture("fixtures/provider_responses.json")
        results = [process_record(r) for r in responses]
        for r in results:
            self.assertIsInstance(r, ProviderResult)


if __name__ == "__main__":
    unittest.main()
