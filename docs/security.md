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

## Breached-password checking: review and recommendation (not implemented in this pass)
`PwnedPasswordsClient` already does the right thing: only the 5-char SHA-1 prefix leaves, `Add-Padding: true`, errors never read as "safe", no redirects. Recommended wiring:
1. **Server side**, at register-confirm, password reset and password change (not at login). The password already reaches the server over TLS for Argon2, so a server check adds no exposure; a browser-side check would be advisory only. Hash in memory, send the prefix, never log the prefix, hash or count.
2. **Reject on any hit** with a generic message ("this password appears in known breaches, choose another"); no count shown. Keep the 12-character minimum.
3. **Fail open** on timeout/error (2-3 s timeout, not 10): a third-party outage must not block sign-up or account recovery. Log the outcome class only, and alert on sustained errors.
4. Cache the *range response* in Redis by prefix (about 24 h): fewer outbound calls and fewer disclosures. Keep it separate from the HIBP email lookup (different consent, different data) and mention it in the privacy notice.
5. Tests: mocked transport for hit / miss / error / padding rows, plus endpoint tests proving the plaintext password and full hash never appear in outbound requests or logs.

## Frontend tests
`npm test` (Vitest + Testing Library, `fetch` mocked): API client (CSRF header, errors), registration (generic result, no sign-in), login (safe `next=`, unconfirmed flow), email confirmation (no auto-submit, password required), password reset, app-shell session handling (401 redirect, sign-out always leaves). They do not exercise a real browser or backend; live checks were run separately.

## Remaining issues
**BLOCKER (before public launch)**
- Real email delivery (SendGrid) is unverified; sign-up and password reset depend on it.
- Production reverse proxy and `TRUSTED_PROXY_HOPS` must be configured and verified together (see above) before launch.
**HIGH**
- Breached-password checking not yet wired in (recommendation above).
- Redis outage blocks all sign-in (fail closed, by design); needs monitoring and a Redis HA plan before launch.
**MEDIUM**
- Audit retention purge is not scheduled; no alerting on audit events.
- Distributed guessing can still cause a bounded 5-minute lock on a targeted account.
- Small residual timing/size differences between new and existing registrations beyond the Argon2 equalisation.
- Argon2 parameters are defaults, not tuned.
- Dev-only token echo distinguishes new from existing addresses while the mock mailer is on.
- No automated browser (end-to-end) tests in the repo; frontend tests mock the API.
- Redundant UNIQUE constraints from 0001 on Postgres; live HIBP/Twilio unverified; no phone verification.
**DEFERRED (scheduled or excluded by decision)**
- CSP/HSTS/security headers and real HTTPS cookie verification (M11).
- MFA, session/device list UI (excluded from this pass).
- Billing (M10); Dockerfiles and deployment (M12).
