# Authentication and session security

## Sessions
- Cookie holds a random 256-bit token; the DB stores only its keyed HMAC digest (`auth_sessions`). A DB leak yields no usable cookies.
- Absolute lifetime 12 h, idle timeout 2 h, both enforced server-side. A fresh token is issued on every login (no fixation).
- Logout revokes the row, so a copied cookie is rejected immediately (401). `POST /auth/logout-all` revokes every session; changing or resetting a password revokes all others.
- Cookies: `ba_session` HttpOnly, SameSite=Lax, Path=/, Max-Age = session TTL. In production (or `BREACHALERT_COOKIE_SECURE=true`) it becomes `__Host-ba_session` + Secure. `ba_csrf` is JS-readable by design (double-submit, `X-CSRF-Token`), rotated on login.

## Throttling and lockout (DB-backed, keys are digests only)
| Policy | Limit | Effect |
|---|---|---|
| Login, per account | 5 failures / 15 min | 15 min lock, doubling per repeat up to 24 h |
| Login, per IP | 20 failures / 15 min | lock |
| Reset request, per account / IP | 3 / h, 10 / h | 429 |
| Reset confirm, per IP | 10 / 15 min | 429 |
Locks are checked before password verification and unknown accounts are throttled and timed identically (dummy Argon2 verify), so responses do not reveal whether an account exists. 429 carries `Retry-After`.
`X-Forwarded-For` is ignored unless `BREACHALERT_TRUSTED_PROXY_HOPS` is set (dev setup sets 1 for the Next.js proxy). Set it to the real proxy count in production, otherwise all users share one IP.

## Password reset
Request always returns 202 (no enumeration). Token: random, 30 min, only its HMAC digest stored, single-use (atomic `UPDATE … WHERE used_at IS NULL`), new request voids older tokens, success revokes all sessions and sends a "password changed" notice. The token is echoed in the response only outside production with the mock mailer.

## Remaining gaps (later milestones)
1. No email-verified registration; duplicate-email registration returns 409 (existence leak).
2. No breached-password check on register/reset (`PwnedPasswordsClient` exists, unwired).
3. No MFA; no session/device list UI.
4. Security headers (CSP, HSTS, frame, referrer) not set yet (M11).
5. Throttle is DB-based: counters can race under concurrency, and lockout can be used to deny a known user login (mitigated by IP-independent 15 min start; no CAPTCHA/unlock email).
6. Secure/`__Host-` cookies are only exercised in production over HTTPS; untested on a real TLS deployment.
7. Argon2 parameters are defaults, not tuned to target hardware.
8. No admin audit log of security events.
9. Real SendGrid reset delivery unverified (no credentials); Postgres path and migrations 0002–0004 not run on real Postgres.
10. No automated frontend/browser tests in the repo; no phone verification; no Dockerfiles (M12).
