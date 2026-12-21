# Authentication and session security

## Sessions
- Cookie holds a random 256-bit token; the DB stores only its keyed HMAC digest (`auth_sessions`). A DB leak yields no usable cookies.
- Absolute lifetime 12 h, idle timeout 2 h, both enforced server-side. A fresh token is issued on every login (no fixation).
- Logout revokes the row, so a copied cookie is rejected immediately (401). `POST /auth/logout-all` revokes every session; changing or resetting a password revokes all others.
- Cookies: `ba_session` HttpOnly, SameSite=Lax, Path=/, Max-Age = session TTL. In production (or `BREACHALERT_COOKIE_SECURE=true`) it becomes `__Host-ba_session` + Secure. `ba_csrf` is JS-readable by design (double-submit, `X-CSRF-Token`), rotated on login.

## Registration and email verification
- `POST /auth/register` always answers `202 {"accepted": true}` with no session, for new, unverified and already-registered addresses. Response time is equalised (Argon2 runs on every path). The outcome goes only to the address owner: a confirmation link, or "you already have an account".
- Confirming (`POST /auth/verify-email`, token + password) is single-use, 24 h, digest-only storage, atomic claim. **The password is set at confirmation**, so a password submitted by someone who pre-registered the victim's address is discarded (pre-hijacking), and opening the link alone (mail scanners) does nothing. Login is refused until verified (403 only after a correct password, so nothing leaks to guessers).
- Password reset completion also proves control of the address. Migration 0005 marks pre-existing accounts verified (they predate verification).
- In development with the mock mailer the token is echoed in the response (never in production, never with a real mail provider); that echo is the only place new/existing addresses differ.

## Throttling and lockout (Redis, atomic; `BREACHALERT_THROTTLE_BACKEND=redis`)
One Lua script per hit, so concurrent requests cannot slip past a limit (tested with 60 concurrent hits on real Redis). Keys hold keyed digests only. If Redis is unreachable or not configured, auth endpoints fail closed (503): no silent downgrade. `database` is an explicit opt-in for local use without Redis (not race-free).
| Key | Limit | Effect |
|---|---|---|
| Login, per (account, IP) | 5 failures / 15 min | 15 min lock, doubling to 24 h |
| Login, per account, any IP | 30 failures / h | 5 min lock, never escalates |
| Login, per IP | 20 failures / 15 min | lock |
| Mail endpoints (register, reset, resend), per IP and per (address, IP) | 10 / h and 3 / h | visible 429 for the caller only |
| Mail endpoints, per address | 6 / h | mail silently skipped, still 202 |
| Verify / reset confirm, per IP | 10 failures / 15 min | 429 |
A stranger can only lock their own address-and-IP pair, so they cannot lock out the owner; guessing from many IPs hits the short per-account lock (worst case about 8% unavailability for a targeted account, bounded, and password reset is never blocked). A successful reset clears the account and current-device locks.
**Proxy headers:** only `client_ip()` trusts `X-Forwarded-For`, and only for `BREACHALERT_TRUSTED_PROXY_HOPS` hops (default 0). Run the API with `python -m backend.app.asgi` (or `--no-proxy-headers`): uvicorn otherwise trusts 127.0.0.1 and lets a client-supplied header overwrite the address (found live through the Next.js proxy; the dev rewrite also forwards the client's header unchanged, so keep hops at 0 there). Verify the real proxy before raising hops.

## Audit trail
`audit_events`: event code, outcome, keyed digests of account and IP, user id, fixed `detail` codes (vocabulary enforced). Covers registration, verification, login success/failure/unverified, lockout, rate limit, logout(-all), password change, reset request/complete/fail, account deletion. No emails, IPs, tokens or passwords (tested). Writes are best-effort (a failure is logged by class, never breaks sign-in). Account deletion unlinks events from the person; `audit.purge_older_than()` exists, retention default 180 days (scheduling it is open).

## PostgreSQL verification (PostgreSQL 16, real container, `BREACHALERT_TEST_POSTGRES_URL`, scratch DB named `*_test`)
Migrations 0001-0005 apply cleanly; full downgrade to base and back; 0005 backfill and downgrade keep data; a mid-migration failure rolls back completely (transactional DDL: no half-applied columns, version unchanged) and a re-run recovers; auth flows pass on Postgres (found and fixed: a model/migration enum drift; throttle keys are within varchar(128)). Remaining harmless drift: two redundant UNIQUE constraints from 0001 beside the unique indexes. Run: `BREACHALERT_TEST_POSTGRES_URL=postgresql+psycopg://user:pw@host/breachalert_test pytest backend/tests/test_migrations_postgres.py`.

## Breached-password protection (implemented)
Pwned Passwords range API (k-anonymity), server side, at registration, email confirmation (where the password is actually set), password reset and password change. Not at login, so existing users are never locked out by a new breach.
- Only the 5-character SHA-1 prefix leaves the process (`Add-Padding: true`, HTTPS, no cookies). The plaintext, the full hash and the suffix are never sent, logged, audited or stored (tested at the HTTP layer and in logs).
- A hit is rejected with `422 password-compromised` and a fixed message (no count). The answer depends only on the password, so it reveals nothing about accounts. Checks run before the mail quota and before a one-time link is consumed, so a rejected password costs the user nothing and the link survives a retry.
- **Fails open** on timeout, 5xx or malformed answers (3 s timeout); logged by class only; errors are never cached and never read as "safe".
- Range responses are cached in Redis by prefix (compressed, count > 0 rows only, TTL 6 h) with an hourly write budget (5000), because Redis runs `noeviction` and also holds the job queue: random submissions cannot grow it without bound. A Redis problem skips the cache and still checks live.
- Verified live against the real service (2026-12-21): a known-bad password was rejected and a random one passed; only `/range/<5 hex>` was requested. Settings: `BREACHALERT_PWNED_PASSWORDS_ENABLED` (default true), `..._TIMEOUT_SECONDS`, `..._CACHE_TTL_SECONDS`.
- Known limits: the check endpoints can be used to query HIBP through us (public data, cached, IP limits apply to failures only); the screen does not check similarity to the email or common patterns.

## Account mail (Brevo)
Provider decision (2026-12-21): **Brevo** transactional email API (`POST https://api.brevo.com/v3/smtp/email`, `api-key` header, 201 = sent). SendGrid support was removed; a stale `EMAIL_PROVIDER=sendgrid` fails with "unknown email provider" instead of silently falling back.
Registration confirmation, "you already have an account", reset link and "password changed" notice go through `notifications/auth_mail.py`: up to 3 attempts for transient errors (429, 5xx, timeouts, network), no retry for 401/402/403/other 4xx, outcome logged as a fixed reason (kind of mail only, never address, link, token, body or key; only a Brevo error `code` that looks like `[a-z_]+` is appended, the free-text `message` is never read), and a health counter (`/ready` -> `email`). A mail failure never changes the HTTP answer. The key is sent only to the fixed Brevo host (there is no configurable base URL). Brevo has no idempotency key, so a retry after an ambiguous timeout can duplicate a message.

### Setup
1. In Brevo: *SMTP & API -> API keys* -> generate a v3 key (`xkeysib-...`). Keep it server-side (`BREACHALERT_BREVO_API_KEY` in `.env` or your secret manager). Never commit it.
2. *Senders, domains & dedicated IPs*: authenticate your domain (Brevo's DKIM and SPF records, plus a DMARC policy) or validate a single sender. `BREACHALERT_EMAIL_FROM` must be that address; `BREACHALERT_EMAIL_FROM_NAME` is the display name.
3. If your Brevo account restricts API calls to authorised IPs, add the API server's outbound IP; otherwise requests fail with 401 ("rejected credentials, IP or sender").
4. Environment: `BREACHALERT_EMAIL_PROVIDER=brevo`, `BREACHALERT_BREVO_API_KEY`, `BREACHALERT_EMAIL_FROM`, `BREACHALERT_EMAIL_FROM_NAME`, `BREACHALERT_FRONTEND_URL` (public https URL: every emailed link is built from it, never from request headers), and in production the recorded tracking decision (see below).
5. Check: `python -m backend.app.dev_tools mail-check you@your-domain` sends one message and prints only accepted / not accepted. Then confirm it arrived (and check spam), look at *Transactional -> Logs* in Brevo for bounces, and run a real registration, confirmation and password reset against a real mailbox. Acceptance (HTTP 2xx) is not delivery.
6. `/ready` (503 until fixed) reports: `brevo_api_key_missing`, `email_provider_unknown`, and in production `email_provider_mock_in_production`, `email_from_is_placeholder` (a `.example`/`.test` address), `frontend_url_not_public_https`, and every `brevo_tracking_*` code below. In any environment: `email_from_invalid`.

### Click tracking and link rewriting: NOT controllable from our side
Checked against Brevo's API reference (2026-12-21): the send endpoint documents **no option to disable click tracking or link rewriting**. `removeTrackingPixel` (open pixel only, "click tracking is unchanged") is Enterprise-only, and `contactPixelTrackingConsent` is ignored unless a per-contact consent feature is enabled on the account. Brevo community threads confirm there is no per-message switch and that account-level disabling is available on request (reported for Enterprise customers) and that Brevo keeps copies of sent emails, including their links, in its logs. So the requirement "disable click tracking for authentication emails" **cannot be enforced in code**, and this is not verified either way for our account.
What the adapter does (best effort, unverified against live Brevo): sends URLs as plain text with no HTML anchors (nothing for a rewriter to wrap in the HTML part), sets `contactPixelTrackingConsent=false` and `removeTrackingPixel=true`.
### The production gate: a recorded decision, not a flag
A boolean "reviewed" flag would be set without thought, so it was removed (setting the old `BREACHALERT_EMAIL_LINK_TRACKING_REVIEWED` does nothing). Production `/ready` returns 503 until all of these are set and consistent (`core/email_policy.py`):
| Variable | Meaning |
|---|---|
| `BREACHALERT_EMAIL_TRACKING_DECISION` | `disabled_by_provider` or `risk_accepted` |
| `..._DECIDED_BY` | accountable person or role (placeholders such as `todo`, `ok`, `yes` are rejected) |
| `..._DECIDED_ON` | `YYYY-MM-DD`; **expires after 180 days** (readiness fails again, forcing a re-review); future dates rejected |
| `..._REFERENCE` | ticket / ADR / document where the decision is recorded |
| `..._OBSERVED_LINK_HOST` | `disabled_by_provider` only: the host of the link in a **real received email**; must equal the host of `BREACHALERT_FRONTEND_URL` (a Brevo or other host means links are being rewritten, so the claim fails) |
`risk_accepted` additionally requires the compensating controls to stay in place: reset links <= 30 min and confirmation links <= 24 h (`brevo_tracking_risk_accepted_with_long_token_ttl` otherwise). Startup logs the decision (who, when, reference) for the record, and `/ready` shows only the decision type and days until expiry (no names, no reference). This does not prove the decision is true (nothing in code can); it makes a lazy or false one deliberate, attributable, time-limited and checkable by whoever receives the email.

### Retention and previews (what is and is not known)
- **Brevo side (not verifiable from here):** Brevo reportedly stores sent transactional emails, including their links, and shows them in *Transactional -> Logs*. Its retention period was not confirmed in documentation and is deliberately not stated here: look it up in your account/DPA and record it in the decision reference. Treat anyone with access to the Brevo dashboard, and Brevo staff, as able to read unspent links. Restrict dashboard users and enable 2FA on the Brevo account.
- **Our side:** the notification outbox stores no message bodies (only breach name, channel, status, a fixed error string). Auth mail is not stored at all. The in-memory mock sender keeps messages for the process lifetime in development only. The dev token echo in API responses requires `EMAIL_PROVIDER=mock` outside production, so it can never be active with Brevo (tested).
- **Browser/server side of the link:** `/reset-password`, `/verify-email` and `/verify` are served with `Referrer-Policy: no-referrer` and `Cache-Control: no-store` (verified on a real build), so the token in the URL is not sent in `Referer` to anything the page loads and is not cached. Tokens arrive in the query string and are submitted in POST bodies; access logs of a reverse proxy in front of the *frontend* will contain the query string: configure it to drop query strings for these paths (or log without them).
- **Tokens in logs:** tested end to end (below).

### What is verified about log hygiene (tests, not assumptions)
A full lifecycle (register new/existing, confirm, wrong/expired/breached/too-short inputs, resend, reset, change password, login failures) plus every provider failure mode (500/401/402/400/429 replies that themselves contain the key and the address, timeouts, network errors, a sender raising an exception containing key, address and body) is run with every logger at DEBUG and JSON formatting including tracebacks: no key, token, password, address or link appears (a mutation check confirmed the test fails if the body is logged). Also verified: `repr()`/`str()` of messages, results and senders; idempotency keys carry no token fragment or user id (they used to include `token[:8]`); validation errors do not echo submitted secrets; HTTP client loggers stay at WARNING; a real uvicorn process's output (including the access log) contains no secret; links are built from configuration, not the `Host`/`X-Forwarded-Host` headers.

### Manual tests you must perform (with real Brevo credentials)
1. **Brevo account:** create a v3 API key (*SMTP & API*); authenticate your sending domain (DKIM, SPF, DMARC) or validate a sender; if API IP restrictions are on, add the server's outbound IP. Restrict dashboard users, enable 2FA.
2. **Configure** (`.env` or secret manager, never commit): `BREACHALERT_EMAIL_PROVIDER=brevo`, `BREACHALERT_BREVO_API_KEY`, `BREACHALERT_EMAIL_FROM` (the validated address), `BREACHALERT_EMAIL_FROM_NAME`, `BREACHALERT_FRONTEND_URL=https://your-public-host`.
3. **Delivery smoke test:** `python -m backend.app.dev_tools mail-check you@your-mailbox`. Expect "accepted by brevo (HTTP 2xx)". A failure prints only a fixed reason (401: key, IP list or sender; 402: credits; 400: sender/address). Then confirm the message **arrives in the inbox** (check spam) and appears in Brevo *Transactional -> Logs* as delivered.
4. **Link rewriting (decides the production gate):** register a real mailbox via the app, open the received confirmation email's **source** and read the link. (a) Host is your `FRONTEND_URL` host -> tracking is not rewriting; record `disabled_by_provider` with that host. (b) Any other host -> rewriting is on: ask Brevo to disable link tracking for transactional email and repeat, or record `risk_accepted`. Do the same for the reset email. Check the plain-text part and the HTML part.
5. **Registration + verification:** register, receive the mail, open the link (page must show the password form, not auto-confirm), choose a password, sign in. Reopen the same link: must say invalid or expired. Register the same address again: you should get the "you already have an account" mail and the page gives no hint.
6. **Password reset:** request a reset for the account and for an unknown address (same page message; only the real one gets mail), open the link, set a new password, reuse the link (must fail), confirm the "password changed" notice arrives and other sessions are signed out.
7. **Failure behaviour:** temporarily set a wrong `BREACHALERT_BREVO_API_KEY`; register: the page still shows the generic message, the log has one line `auth mail verify-account NOT delivered: provider rejected credentials, IP or sender (401)`, `/ready` -> `email.status` becomes `degraded` after 3 failures. Check that no key, link or address is in the log output you collected. Restore the key.
8. **Readiness:** with `ENV=production`, `GET /ready` must be 503 listing the `brevo_tracking_*` problems until the decision variables are set, then 200 (given Redis, proxy and the other checks). Try a placeholder value (`todo`) and an old date: it must stay 503.
9. **Referer/cache headers:** `curl -I https://your-host/reset-password?token=x` shows `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.
10. **Deliverability:** send to Gmail and Outlook addresses; check spam placement, SPF/DKIM/DMARC pass in the message headers.

**Status: verified against a mocked transport only** (request shape, links that actually confirm and reset, retries, every status mapping, secret and link hygiene, readiness). **Live delivery through Brevo has NOT been verified**: no Brevo key is configured here and no email was sent.

## Redis reliability
- Throttling still **fails closed** (503 on every auth endpoint) with no fallback store; tests assert nothing is counted in the database during an outage.
- The auth Redis client has 1 s timeouts and **no retries** (redis-py's default retries made a dead Redis cost about 10 s per login on Windows).
- Operator visibility: outage logged once per 30 s with the exception class only (never the URL, which holds the password), recovery logged; boot-time line for reachable/unreachable Redis, production with the database throttle, and production with the mock mailer.
- `/ready`: 503 if Redis is unreachable, or in production with a non-Redis throttle or mock email, or with the Redis throttle but no Redis URL. Also reports `redis_latency_ms`, `redis_persistence` (AOF/RDB write error), `redis_memory` (when `maxmemory` is set), `throttle` health and `email` health. Alert on `status != ready`, `redis_persistence == error` and `throttle.status == unavailable`.
- Still open: no Redis HA/replication; health is process-local (each API instance reports its own).

## Proxy and client IP
See [deployment-proxy.md](deployment-proxy.md): exact nginx configuration, the four rules, and what was verified (real nginx in Docker, real uvicorn processes).

## Frontend tests
`npm test` (Vitest + Testing Library, `fetch` mocked): API client (CSRF header, errors), registration (generic result, no sign-in), login (safe `next=`, unconfirmed flow), email confirmation (no auto-submit, password required), password reset, app-shell session handling (401 redirect, sign-out always leaves). They do not exercise a real browser or backend; live checks were run separately.

## Remaining issues (2026-12-21)
**BLOCKER (before public launch)**
- Live Brevo delivery not verified (needs your key and a validated sender; steps above). Sign-up and password reset depend on it.
- Brevo click tracking / link rewriting cannot be disabled via the API: manual test 4 decides it and the recorded decision unlocks production readiness. Until then single-use links may pass through a third-party redirector and be retained in Brevo's logs.
- Brevo's retention period for sent-email content is unverified (manual test list, "Retention").
- Production proxy configured per [deployment-proxy.md](deployment-proxy.md) must be tried on the real deployment (the nginx config was verified locally only; other proxies/CDNs were not).
**HIGH**
- No Redis high availability: a Redis outage refuses all sign-in (by design). Needs a managed/replicated Redis and alerting on `/ready`.
**MEDIUM**
- Audit retention purge is not scheduled; no alerting on audit events.
- Redis and email health are per-process; no central metrics/alerting pipeline yet.
- Distributed guessing can still cause a bounded 5-minute lock on a targeted account.
- Small residual timing/size differences between new and existing registrations beyond the Argon2 equalisation.
- Argon2 parameters are defaults, not tuned.
- Dev-only token echo distinguishes new from existing addresses while the mock mailer is on.
- Breached-password check does not test similarity to the email/username; checking endpoints are a (cached, public-data) HIBP proxy.
- No browser end-to-end tests in the repo; frontend tests mock the API.
- A mail failure after the HTTP answer is only logged and counted (no audit event, no alerting, no automatic re-send after 3 attempts); a timeout after Brevo accepted a message can duplicate it.
- Redundant UNIQUE constraints from migration 0001 on Postgres; live HIBP email lookup and Twilio unverified; no phone verification.
**DEFERRED (scheduled or excluded by decision)**
- CSP/HSTS/security headers and real HTTPS cookie verification (M11).
- MFA, session/device list UI.
- Billing (M10); Dockerfiles and deployment (M12).

## Phase 1 final hardening (2026-12-21)
- **Argon2id** parameters are configurable (`BREACHALERT_ARGON2_*`, floors enforced), hashes are upgraded at login, concurrency is capped; `python -m backend.app.dev_tools argon2-bench` measures this machine. Tune so one hash takes ~250-500 ms on production hardware.
- **Retention**: `services/maintenance.py` runs from the worker (Redis-locked, once per `audit_cleanup_interval_seconds`): audit events past `audit_retention_days`, dead sessions, used/expired tokens, stale throttle rows and phone codes.
- **Passwords** may not contain the account's email local part (`password-too-similar`).
- **API headers** (every response, including errors): nosniff, `no-referrer`, `X-Frame-Options: DENY`, CORP/COOP same-origin, restrictive Permissions-Policy, `default-src 'none'` CSP, `Cache-Control: no-store` on `/api`. HSTS (1 year, includeSubDomains, no preload) in production. `/docs`, `/redoc`, `/openapi.json` are disabled in production. No `Server` banner.
- **Frontend CSP** (static, `next.config.ts`): `default-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`, `base-uri/form-action 'self'`, `connect-src 'self'`, `upgrade-insecure-requests` (prod). **Known trade-off:** `script-src` includes `'unsafe-inline'` because Next.js injects inline bootstrap scripts; a nonce-based CSP needs dynamic rendering of every page. Accepted for now; XSS defence rests on React escaping plus the otherwise strict policy and no third-party origins.
- **TLS cookies** verified against a real HTTPS uvicorn with a self-signed cert: `__Host-ba_session` is `Secure; HttpOnly; SameSite=Lax; Path=/`, no `Domain`, HSTS present, CSRF enforced.
- **Phone verification**: SMS alerts only go to a number whose owner confirmed a 6-digit code (keyed digest, 10 min, 5 tries, 60 s resend, Family plan only). Residual risk: a Family user can trigger 1 SMS/min to any number (SMS pumping); add a daily cap if a real SMS provider is enabled.

## Stabilization pass (2026-12-22)
- **SMS caps:** verification texts 5 per account per rolling 24 h (`BREACHALERT_SMS_VERIFICATION_PER_DAY`, 429 `phone-daily-limit`); alert texts 20 per account per 24 h (`..._SMS_ALERTS_PER_DAY`), excess deferred hourly, email never capped.
- **CSP:** removing `'unsafe-inline'` from `script-src` was tried (with Next's experimental SRI) and **breaks the app in a real browser**; reverted. Fixing it needs nonces + dynamic rendering of every page: not done.
- **Redis outage:** sign-in fails closed (503). A circuit breaker (10 s) makes refusals instant after the first failed call; a stopped Redis container otherwise costs 3-8 s per attempt in Docker DNS. Recovery needs no restart (verified on the live stack).
- **Containers:** api/worker/web/proxy run non-root (proxy master drops to `nginx`), read-only root, `cap_drop: ALL` (+CHOWN/SETUID/SETGID for nginx only), `no-new-privileges`, pids limits; postgres/redis have no-new-privileges. Only the proxy publishes a port, on 127.0.0.1 by default.
- **Dependencies:** `pip-audit` (isolated venv) on installed packages and on `requirements.txt` resolution: no known vulnerabilities. Requirements are unpinned (`>=`): builds are not bit-reproducible.
