# Notifications and recommendations (Milestone 8)

**Flow:** worker gets a lookup result → `services/scan_results.record_result` (one transaction: scan row, breach, exposure, and for each *new* exposure one `Notification` + per-channel `NotificationDelivery`) → `notifications/outbox.dispatch_due` sends and tracks state. The runner polls the outbox every 5 s.

| Rule | Where |
|---|---|
| One logical alert per `(watch_id, breach_name)` | unique constraints on `notifications` (existing) and `exposures`; `create_alert` is a no-op when the key exists |
| Retries never make a second alert | retries only update `notification_deliveries` rows |
| Email: always, to the account email. SMS: Family plan **and** a stored phone | `create_alert` |
| Bounded retry | exponential backoff 60 s → 1 h cap, `BREACHALERT_NOTIFY_MAX_ATTEMPTS` (5), then `failed` with `last_error` (visible, fixed text only) |
| Multi-worker safe | delivery claimed by compare-and-set on `next_attempt_at`; a crashed sender's claim expires after `NOTIFY_CLAIM_SECONDS` and the send is retried (at-least-once; idempotency key `watch:breach:channel` is passed to the provider) |
| Failed scans | recorded as failed scans; exposures and alerts untouched |

## Providers (mock by default, no paid credentials needed)
`BREACHALERT_EMAIL_PROVIDER=mock|brevo` (`BREVO_API_KEY`, `EMAIL_FROM`, `EMAIL_FROM_NAME`), `BREACHALERT_SMS_PROVIDER=mock|twilio` (`TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM_NUMBER`). A real provider without credentials fails at startup; it never falls back to mock silently. Mock senders only record messages in memory and mark content `[SIMULATED]`. Adapters were tested with mocked HTTP only; not yet verified against live SendGrid/Twilio.

## Content and privacy
Plain text only. The watched address is masked (`al***@example.test`). SMS never includes advice, only the masked address and breach name. Real HIBP-sourced emails carry the CC BY 4.0 attribution; simulated ones say so. Errors, logs and DB fields never hold addresses, phone numbers, keys or provider bodies.

## Recommendations (`services/recommendations.py`)
Deterministic map from data class to advice (Passwords, credit/payment cards, bank accounts, government IDs, security questions, auth tokens, phone numbers, emails, addresses, names; unknown or empty → generic). Ordered by urgency. Wording is hedged ("may", "consider"), says a breach report does not prove misuse, and avoids legal/financial guarantees and country-specific claims. Surfaced in alert emails and in the exposure `recommendations` field (mock API scan route).

## Schema
Migration `0002_notification_deliveries`: new `notification_deliveries` table and nullable `users.phone_encrypted`.

## Not done
No API to set/verify a phone number (needs a verification step, M9/M10); no public notification-history API on the DB yet (the M3 mock routes still serve `/notifications`); unsubscribe/preferences UI is M9.
