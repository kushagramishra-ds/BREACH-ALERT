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
4. Environment: `BREACHALERT_EMAIL_PROVIDER=brevo`, `BREACHALERT_BREVO_API_KEY`, `BREACHALERT_EMAIL_FROM`, `BREACHALERT_EMAIL_FROM_NAME`, and in production `BREACHALERT_EMAIL_LINK_TRACKING_REVIEWED=true` (see below).
5. Check: `python -m backend.app.dev_tools mail-check you@your-domain` sends one message and prints only accepted / not accepted. Then confirm it arrived (and check spam), look at *Transactional -> Logs* in Brevo for bounces, and run a real registration, confirmation and password reset against a real mailbox. Acceptance (HTTP 2xx) is not delivery.
6. `/ready` (503 until fixed) reports: `brevo_api_key_missing`, `email_provider_unknown`, and in production `email_provider_mock_in_production`, `email_from_is_placeholder` (a `.example`/`.test` address), `brevo_link_tracking_not_reviewed`.

### Click tracking and link rewriting: NOT controllable from our side
Checked against Brevo's API reference (2026-12-21): the send endpoint documents **no option to disable click tracking or link rewriting**. `removeTrackingPixel` (open pixel only, "click tracking is unchanged") is Enterprise-only, and `contactPixelTrackingConsent` is ignored unless a per-contact consent feature is enabled on the account. Brevo community threads confirm there is no per-message switch and that account-level disabling is available on request (reported for Enterprise customers) and that Brevo keeps copies of sent emails, including their links, in its logs. So the requirement "disable click tracking for authentication emails" **cannot be enforced in code**, and this is not verified either way for our account.
What the adapter does (best effort, unverified against live Brevo): sends URLs as plain text with no HTML anchors (nothing for a rewriter to wrap in the HTML part), sets `contactPixelTrackingConsent=false` and `removeTrackingPixel=true`.
What you must do before launch: ask Brevo (support or your account manager) to disable link tracking / anonymise tracking for transactional email on the account, **then verify with a real email**: view the received message's source; if the link host is not your own domain, links are being rewritten. Only then set `BREACHALERT_EMAIL_LINK_TRACKING_REVIEWED=true` (production readiness refuses to pass without it, so the decision is explicit). If Brevo cannot disable it, record the accepted risk, or move confirmation and reset to short one-time codes typed by the user (no link to rewrite; a bigger change, not done here).
Residual exposure if links are rewritten or stored by Brevo: a reset token is valid for 30 minutes and single-use; a confirmation token is single-use, 24 h, and only lets its holder finish *that registration by choosing a password* (it never exposes an existing account); neither is stored in Brevo's account in a form usable after it is spent. Treat Brevo staff and logs as able to see unspent links.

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
- Brevo click tracking / link rewriting cannot be disabled via the API: get it disabled at account level (or accept the risk) and verify with a real email, then set `BREACHALERT_EMAIL_LINK_TRACKING_REVIEWED`. Until then single-use links may pass through a third-party redirector.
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
- Redundant UNIQUE constraints from migration 0001 on Postgres; live HIBP email lookup and Twilio unverified; no phone verification.
**DEFERRED (scheduled or excluded by decision)**
- CSP/HSTS/security headers and real HTTPS cookie verification (M11).
- MFA, session/device list UI.
- Billing (M10); Dockerfiles and deployment (M12).
