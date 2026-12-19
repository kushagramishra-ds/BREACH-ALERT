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

## HIBP live adapter (Milestone 6) — `backend/app/providers/hibp.py`

**Docs consulted 2026-12-20:** https://haveibeenpwned.com/API/v3

| Item | Value |
|---|---|
| Endpoint | `GET https://haveibeenpwned.com/api/v3/breachedAccount/{email}?truncateResponse=false` (email URL-encoded as one path segment) |
| Auth | `hibp-api-key` header (32 hex chars). Needs a Core, Pro or High RPM plan |
| Required header | descriptive `user-agent`; a missing one can give 403 |
| Fields used | `Name`, `BreachDate`, `AddedDate`, `DataClasses`; other fields tolerated and dropped |
| Status codes | 200 results · 400 bad address · 401 missing/invalid key · 403 no UA or no access · 404 no publicly disclosable match · 429 rate limited · 503 down or Cloudflare challenge |
| Retry-After | Optional on 429. Seconds or HTTP date; clamped to 1–3600 s, default `BREACHALERT_HIBP_DEFAULT_RETRY_AFTER_SECONDS` (60) when absent or unparseable |
| Attribution | Data is CC BY 4.0. Show "Have I Been Pwned" with a visible link wherever breach data appears (`providers/disclosure.py: HIBP_ATTRIBUTION`) |
| Test credentials | HIBP documents key `00000000000000000000000000000000` for `hibp-integration-tests.com` test addresses. Not used here, since no real network calls are made yet |

### Privacy decisions
- **Direct email lookup, opt-in only.** The full address is sent to HIBP. This is not anonymous. `LookupRequest.consent_to_share_email` defaults to `False`; without it the adapter returns `consent_required` and makes **no HTTP call**. Show `HIBP_EMAIL_SHARING_DISCLOSURE` at opt-in.
- **k-anonymity is deliberately not used for email lookups** (owner decision), although HIBP offers it on Pro plans.
- **Passwords use the Pwned Passwords range API (k-anonymity)**, `providers/pwned_passwords.py`. Only the first 5 hex chars of the SHA-1 leave the process. `Add-Padding: true` is sent and count-0 rows are discarded. Prefer `check_sha1()` so clients hash first and the backend never sees plaintext. Passwords are never stored or logged. Errors return `error`, never "not pwned".
- **Secrets stay server-side.** The key comes only from `BREACHALERT_HIBP_API_KEY`. It never appears in logs, `repr()`, or `detail` text. Redirects are not followed, so the key never goes to another host. httpx/httpcore loggers are held at WARNING, because their INFO lines include the request URL (and so the email). A test covers this.

### Mocked vs real
- No API key exists yet, so every test uses `httpx.MockTransport` and no network.
- `LookupResult.simulated` / `PasswordCheckResult.simulated` mark simulated data. `MockProvider` always sets it. `HibpProvider(simulated=True)` is for test transports, and the flag is set at construction, never guessed. Show `SIMULATED_DATA_NOTICE` whenever `simulated` is true.
- To go live: set `BREACHALERT_PROVIDER_MODE=hibp`, `BREACHALERT_HIBP_API_KEY`, and a real `BREACHALERT_HIBP_USER_AGENT` with a contact address. No code change is needed. With `hibp` mode and no key, lookups return `unauthorized` instead of calling out.

### Config (env, all optional except the key)
`BREACHALERT_HIBP_API_KEY`, `BREACHALERT_HIBP_USER_AGENT`, `BREACHALERT_HIBP_BASE_URL`, `BREACHALERT_HIBP_TIMEOUT_SECONDS` (default 10), `BREACHALERT_HIBP_DEFAULT_RETRY_AFTER_SECONDS`, `BREACHALERT_PWNED_PASSWORDS_BASE_URL`.

New outcome: `consent_required` (not a success, not retryable).
