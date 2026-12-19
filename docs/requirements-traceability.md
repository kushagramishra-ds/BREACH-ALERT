# Requirements Traceability Matrix

**Project:** BreachAlert — Personal Data Breach Monitoring Service  
**Source:** Starter resource pack (START_HERE.md, PROJECT_BRIEF.md, RESOURCE_GUIDE.md, CONTRACT.md, ACCEPTANCE.md, DESIGN_NOTES.md, fixtures, starter code)  
**Date:** 2026-12-15  
**Milestone:** 1 — Product scope, requirements and architecture decisions

---

## 1. Source Requirements Inventory

| ID | Source Document | Requirement Statement | Category |
|----|-----------------|----------------------|----------|
| SR-01 | PROJECT_BRIEF.md | Integrate with HIBP (or similar) breach API | Core |
| SR-02 | PROJECT_BRIEF.md | Implement rate limiting with Redis cache and queue system | Core |
| SR-03 | PROJECT_BRIEF.md | Ad-hoc scan when user adds email | Core |
| SR-04 | PROJECT_BRIEF.md | Scheduled nightly Cron job re-checking all emails | Core |
| SR-05 | PROJECT_BRIEF.md | User registration and authentication | Auth |
| SR-06 | PROJECT_BRIEF.md | Email ownership verification before monitoring | Auth/Security |
| SR-07 | PROJECT_BRIEF.md | Multiple watched emails per user | Core |
| SR-08 | PROJECT_BRIEF.md | Breach timeline visualization with data classes | UI |
| SR-09 | PROJECT_BRIEF.md | Instant notifications via SendGrid/Mailgun | Notifications |
| SR-10 | PROJECT_BRIEF.md | Actionable advice based on data classes | Core |
| SR-11 | PROJECT_BRIEF.md | Free tier: 1 email, manual scans only | Plans |
| SR-12 | PROJECT_BRIEF.md | Family tier: 5 emails, daily scans, SMS alerts | Plans |
| SR-13 | PROJECT_BRIEF.md | Stripe integration for Family plan (Week 4) | Plans/Billing |
| SR-14 | PROJECT_BRIEF.md | Privacy-first: don't store breach results permanently in plaintext | Security |
| SR-15 | PROJECT_BRIEF.md | Document API integration and rate limiting strategies | Documentation |
| SR-16 | CONTRACT.md | Watch: {id, user_id, email, verified_at} | Data Contract |
| SR-17 | CONTRACT.md | Exposure: {watch_id, breach_name, first_seen_at} | Data Contract |
| SR-18 | CONTRACT.md | Alert idempotency key: (watch_id, breach_name) | Data Contract |
| SR-19 | CONTRACT.md | Failed scans never clear existing exposure state | Reliability |
| SR-20 | CONTRACT.md | Validate inputs, enforce resource ownership, opaque identifiers | Security |
| SR-21 | CONTRACT.md | Keep secrets out of logs, bounded timeouts and retries | Security |
| SR-22 | CONTRACT.md | Persist UTC timestamps, distinguish fixture observation from processing time | Data Contract |
| SR-23 | ACCEPTANCE.md | Unverified address not scanned | Acceptance |
| SR-24 | ACCEPTANCE.md | Duplicate provider match sends one alert | Acceptance |
| SR-25 | ACCEPTANCE.md | HTTP 429 honors retry delay | Acceptance |
| SR-26 | ACCEPTANCE.md | HTTP 503 retries boundedly | Acceptance |
| SR-27 | ACCEPTANCE.md | HTTP 404 interpreted only under adapter contract | Acceptance |
| SR-28 | ACCEPTANCE.md | Cross-user access denied | Acceptance |
| SR-29 | ACCEPTANCE.md | Deletion clears watch/cache/notification data per retention policy | Acceptance |
| SR-30 | DESIGN_NOTES.md | Mock envelopes are teaching contracts, not guaranteed live format | Architecture |
| SR-31 | DESIGN_NOTES.md | No real leaked credentials included | Security |
| SR-32 | DESIGN_NOTES.md | Email lookups ≠ anonymous; evaluate k-anonymity | Privacy |
| SR-33 | DESIGN_NOTES.md | Record scan time and provider AddedDate separately from breach date | Data Contract |
| SR-34 | RESOURCE_GUIDE.md | Fixture formats are local contracts; empty/error cases intentional | Testing |
| SR-35 | START_HERE.md | Build email verification, mock provider, cache, queue, scheduled scan, dashboard, notification outbox | Core |
| SR-36 | START_HERE.md | Keep billing sandbox optional | Plans |

---

## 2. Derived Implementation Requirements

| ID | Derived From | Requirement | Priority | Milestone |
|----|--------------|-------------|----------|-----------|
| IR-01 | SR-01, SR-30 | Provider abstraction interface with mock + HIBP implementations | P0 | 5-6 |
| IR-02 | SR-02, SR-04 | Redis-backed cache (24hr TTL) and rate-limited queue | P0 | 7 |
| IR-03 | SR-03 | Ad-hoc scan trigger after email verification | P0 | 2, 4 |
| IR-04 | SR-04, SR-11, SR-12 | Scheduler with plan-based eligibility (Family only) | P0 | 7 |
| IR-05 | SR-05, SR-06 | User auth + email verification flow (token, expiry, single-use) | P0 | 4 |
| IR-06 | SR-07, SR-11, SR-12 | Watch management with plan limits (1 Free / 5 Family) | P0 | 4, 10 |
| IR-07 | SR-08, SR-10, SR-33 | Dashboard showing breach name, dates, data classes, scan time, first_seen_at | P0 | 9 |
| IR-08 | SR-09 | Notification outbox with email adapter (SendGrid/Mailgun + mock) | P0 | 8 |
| IR-09 | SR-10 | Deterministic advice mapping from DataClasses (Passwords, Credit Cards, etc.) | P0 | 8 |
| IR-10 | SR-12 | SMS adapter for Family plan (mock + pluggable) | P1 | 8 |
| IR-11 | SR-13 | Stripe test-mode integration (optional, after core) | P2 | 10 |
| IR-12 | SR-14, SR-19, SR-31 | Encrypted email storage, keyed HMAC for lookup, no raw breach data | P0 | 4 |
| IR-13 | SR-15 | API integration guide documentation | P1 | 11 |
| IR-14 | SR-16, SR-17, SR-18, SR-22 | Database models matching contracts with UTC timestamps | P0 | 4 |
| IR-15 | SR-20, SR-21 | Authorization enforcement, input validation, sanitized logging | P0 | 4 |
| IR-16 | SR-23-29 | Automated tests for all 7 acceptance scenarios | P0 | 2, 11 |
| IR-17 | SR-32 | HIBP direct lookup privacy disclosure or k-anonymity path | P0 | 6 |
| IR-18 | SR-33 | Separate timestamp fields: breach_date, added_date, scan_time, first_seen_at, processing_time | P0 | 4, 5 |

---

## 3. MVP Scope vs. Backlog

### MVP (Must Have for Local Demo)
| Requirement | Traceability |
|-------------|--------------|
| User registration, login, session | SR-05 |
| Email verification flow (token, expiry, single-use, resend limits) | SR-06, IR-05 |
| Add/remove watched emails with plan limits | SR-07, SR-11, SR-12, IR-06 |
| Mock provider using fixtures (200, 404, 429, 503) | SR-01, SR-30, SR-34, IR-01 |
| Ad-hoc scan after verification | SR-03, IR-03 |
| Redis cache (24hr) + rate-limited queue | SR-02, IR-02 |
| Scheduled scans for Family watches only | SR-04, SR-12, IR-04 |
| Exposure persistence with contract fields | SR-16, SR-17, SR-18, SR-22, IR-14, IR-18 |
| Notification outbox with idempotency (watch_id, breach_name) | SR-18, IR-08 |
| Email notifications (mock + SendGrid/Mailgun adapter) | SR-09, IR-08 |
| Deterministic advice mapping (Passwords, Credit Cards minimum) | SR-10, IR-09 |
| Dashboard: breach timeline, data classes, timestamps, status | SR-08, SR-33, IR-07 |
| Cross-user authorization enforcement | SR-20, SR-28, IR-15 |
| Deletion with cascade (watch, exposure, cache, notifications) | SR-19, SR-29, IR-12 |
| Encrypted email storage + keyed HMAC | SR-14, IR-12 |
| Sanitized logging (no emails, tokens, keys) | SR-21, IR-15 |
| All 7 acceptance scenarios as automated tests | SR-23-29, IR-16 |
| Threat model, retention policy, limitations documented | SR-14, SR-31 |

### Backlog (Post-MVP)
| Requirement | Traceability | Reason |
|-------------|--------------|--------|
| HIBP live adapter | SR-01, IR-01, IR-17 | Requires API key; can demo with mock |
| SMS adapter with live provider | SR-12, IR-10 | Mock works for demo; live credentials optional |
| Stripe test-mode billing | SR-13, IR-11 | Plan entitlements work without payments |
| DeHashed / SpyCloud adapters | SR-01 | MVP uses HIBP only; extensible by design |
| Pwned Passwords integration (k-anonymity) | SR-32 | Separate feature; not in scope |
| Production deployment | SR-15 | Local demo first |
| Advanced UI/UX polish | SR-08 | Functional dashboard first |
| Admin/monitoring endpoints | - | Operational concern |

---

## 4. Open Questions / Assumptions Log

| ID | Question | Source Conflict | Current Interpretation | Decision Needed By |
|----|----------|-----------------|------------------------|-------------------|
| OQ-01 | Scheduled scans: Free tier manual-only vs. nightly Cron for all | PROJECT_BRIEF.md Phase 1 says "nightly Cron job that re-checks all emails"; Free tier says "Manual Scans only" | Scheduler runs nightly; only Family watches are eligible. Free watches never auto-scanned. | Milestone 1 gate |
| OQ-02 | HIBP direct email lookup vs. k-anonymity | DESIGN_NOTES.md: "do not claim email queries are anonymous" | Implement direct lookup with explicit user disclosure; evaluate k-anonymity for subscription tier | Milestone 6 |
| OQ-03 | Breach data retention: "not storing results permanently in plaintext if possible" | PROJECT_BRIEF.md Deliverable 2 | Store normalized metadata only (name, dates, data classes); encrypt emails; document retention periods | Milestone 4 |
| OQ-04 | SMS provider for Family plan | PROJECT_BRIEF.md: "SMS Alerts" but no provider specified | Mock adapter for local; document live provider choice as deferred decision | Milestone 8 |
| OQ-05 | "Dark Web" marketing vs. public API reality | PROJECT_BRIEF.md: "scans the Dark Web (simulated via public breach APIs)" | Product monitors provider data; never claims full Dark Web crawling. Clear onboarding language. | Milestone 9 |
| OQ-06 | Stripe: test-mode only or production-ready? | START_HERE.md: "Keep billing sandbox optional"; PROJECT_BRIEF.md Week 4: "Implement Stripe" | Plan entitlements enforced without Stripe. Stripe test-mode added only after core works, if credentials available. | Milestone 10 |

---

## 5. Acceptance Criteria Traceability

| AC # | Acceptance Scenario | Source | Implementation Requirements | Test Location |
|------|---------------------|--------|----------------------------|---------------|
| AC-01 | Unverified address not scanned | ACCEPTANCE.md #1, SR-23 | Verification gate in monitoring service; watch.verified_at required | Milestone 2, 4, 11 |
| AC-02 | Duplicate provider match → one exposure + one alert | ACCEPTANCE.md #2, SR-24 | DB unique constraint (watch_id, breach_name); idempotent outbox | Milestone 4, 8, 11 |
| AC-03 | HTTP 429 honors retry delay | ACCEPTANCE.md #3, SR-25 | Queue respects Retry-After / retry_after_seconds; no tight loops | Milestone 7, 11 |
| AC-04 | HTTP 503 bounded retry then failed status | ACCEPTANCE.md #4, SR-26 | Exponential backoff, max attempts, explicit failure state | Milestone 7, 11 |
| AC-05 | HTTP 404 = no public matches per adapter contract | ACCEPTANCE.md #5, SR-27 | Adapter documents 404 semantics; UI shows "no public matches" not "never breached" | Milestone 5, 9, 11 |
| AC-06 | Cross-user access denied | ACCEPTANCE.md #6, SR-28 | Ownership checks on all watch/exposure/notification endpoints | Milestone 4, 11 |
| AC-07 | Deletion clears watch/cache/notification data per policy | ACCEPTANCE.md #7, SR-29 | Cascade delete + Redis key invalidation + outbox handling | Milestone 4, 11 |

---

## 6. Prioritized Backlog (Execution Order)

| Phase | Milestone | Focus | Key Deliverables |
|-------|-----------|-------|------------------|
| 1 | M1 | Scope & Architecture | This document, ADR-0001, architecture.md, api-contract.md |
| 2 | M2 | Fixture-driven core logic | starter/core.py implementation, core tests |
| 3 | M3 | Backend scaffold & API contracts | FastAPI app, schemas, config, health endpoints |
| 4 | M4 | Persistence, auth, authorization | SQLAlchemy models, Alembic migrations, auth, verification, deletion |
| 5 | M5 | Provider abstraction + mock | BreachProvider interface, mock adapter, contract tests |
| 6 | M6 | HIBP live adapter | HIBP implementation, privacy disclosure, safe integration tests |
| 7 | M7 | Redis cache, queue, scheduler | Cache, rate-limit, Celery workers, Beat scheduler, plan eligibility |
| 8 | M8 | Notifications & advice | Outbox, email/SMS adapters, deduplication, advice mapping |
| 9 | M9 | Frontend dashboard | React + TS + Vite + Tailwind, auth, watches, dashboard, deletion |
| 10 | M10 | Plan enforcement & optional billing | Free/Family limits, local plan switching, Stripe test-mode (optional) |
| 11 | M11 | Security, QA, acceptance | Threat model, all AC tests, security review, test report |
| 12 | M12 | Deployment & demo | Docker images, prod deploy, HTTPS, workers, scheduler, final docs |

---

*End of Requirements Traceability Matrix*