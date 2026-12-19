# Provider Integration

BreachAlert gets breach data from external providers. It does **not** crawl the Dark Web.
Every provider sits behind one interface, so the monitoring service never sees wire formats.

## Interface (`backend/app/providers/base.py`)

- `BreachProvider.lookup(LookupRequest) -> LookupResult`. It must not raise for provider or transport failures.
- `LookupRequest(watch_id, email)`: each adapter uses the field it needs (the mock uses `watch_id`; a live adapter sends `email` server-side only).
- `LookupResult`: `outcome`, `provider`, `breaches: tuple[NormalizedBreach]`, `retry_after_seconds`, `http_status`, `detail` (safe text only, never emails/keys/bodies).
- `NormalizedBreach(name, breach_date, added_date, data_classes)`: provider dates are kept separate from BreachAlert's own `first_seen_at`. Credential contents are never stored.

### Outcomes

| Outcome | Success? | Retryable? | Meaning |
|---|---|---|---|
| `match` | yes | – | one or more breaches |
| `no_match` | yes | – | no publicly disclosable match. **Not** proof the address was never breached |
| `rate_limited` | no | yes (after `retry_after_seconds`) | provider throttled us |
| `unavailable` | no | yes (bounded) | provider declared temporary outage |
| `timeout` | no | yes (bounded) | no response within timeout |
| `upstream_error` | no | yes (bounded) | unexpected 4xx/5xx |
| `unauthorized` / `forbidden` | no | no | API key or permission problem: alert operators |
| `bad_request` | no | no | we sent an invalid request |
| `malformed` | no | no | body did not match adapter contract |

Failures never clear existing exposures (`backend/app/services/monitoring.py` → `starter.core.process_scan`).

## Mock provider (`backend/app/providers/mock.py`)

Reads the teaching envelope in `fixtures/provider_responses.json` (this is not the HIBP format).

| Envelope | Outcome |
|---|---|
| `http_status: 200` + breaches | `match` (`no_match` if the list is empty; duplicate names collapsed; unknown fields ignored) |
| `404` | `no_match`, by this adapter's contract only |
| `429` + non-negative int `retry_after_seconds` | `rate_limited` (missing/invalid value → `malformed`) |
| `503` | `unavailable` |
| `400` / `401` / `403` | `bad_request` / `unauthorized` / `forbidden` |
| other status | `upstream_error` |
| `"simulate_timeout": true` (test-only) | `timeout` |

`MockProvider` is scripted: lookups for the same `watch_id` return its envelopes in order, then the last one repeats. In the supplied fixture, `a1` returns 200 → 429 → 503. Unknown ids return `no_match`.

## Configuration

`BREACHALERT_PROVIDER_MODE=mock` (default). `get_provider()` builds the adapter. `hibp` raises `NotImplementedError` until Milestone 6, which will add `backend/app/providers/hibp.py` with its own status mapping, privacy disclosure and attribution.

## Tests

`backend/tests/providers/test_mock_provider.py` covers every fixture status, the 4xx/5xx/timeout/malformed cases, scripted ordering, the factory, and monitoring-service behaviour through the interface.
