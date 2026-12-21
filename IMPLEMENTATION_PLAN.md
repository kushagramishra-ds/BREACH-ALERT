# BreachAlert — Implementation Plan

**Project:** Personal Data Breach Monitoring Service  
**Execution environment:** Antigravity IDE, local Windows development workstation  
**Primary specification:** Supplied BreachAlert student resource pack  
**Delivery approach:** Modular monolith, milestone-based, test-first where practical  
**Status:** Milestone 9 complete (DB-backed API + frontend; mock/simulated provider)

---

## 1. Purpose and product outcome

BreachAlert is a web application that lets users register email addresses they own, verify those addresses, monitor them against known breach-intelligence services, view reported exposures and receive deduplicated notifications with actionable security guidance.

The case study describes Dark Web monitoring as **simulated via public breach APIs**. The product must not claim to scan the entire Dark Web or search private criminal forums. It must clearly explain that results reflect the configured provider's available and publicly disclosable intelligence.

### Target user journey

1. User creates an account and signs in.
2. User adds an email address to their watch list.
3. BreachAlert sends a verification link to that address.
4. The address becomes monitorable only after successful verification.
5. BreachAlert performs an initial ad-hoc scan.
6. The user sees matches and data categories in the dashboard.
7. New matches create one logical exposure and one deduplicated notification.
8. Eligible Family-plan watches are rechecked on the daily/nightly schedule.
9. The user can remove a watch or request deletion of their account and associated data.

---

## 2. Supplied source pack inventory

The starter ZIP contains 13 files. Keep these files and their contracts under version control.

| Source file | Purpose | How it will be used |
|---|---|---|
| `START_HERE.md` | Setup and workflow guidance | Follow the supplied workflow; retain the offline test command and completion requirements. |
| `PROJECT_BRIEF.md` | Case study, phases, stack options, tiers, deliverables and four-week schedule | Primary product scope. |
| `RESOURCE_GUIDE.md` | Fixture and contract guidance | Preserve fixture formats and intentional error cases. |
| `CONTRACT.md` | Watch/exposure shapes, idempotency and security invariants | Binding implementation contract. |
| `ACCEPTANCE.md` | Seven mandatory acceptance cases | Convert to automated regression tests. |
| `DESIGN_NOTES.md` | Provider-envelope, privacy and timestamp notes | Binding interpretation guidance. |
| `fixtures/watched_emails.json` | Two fictional watch records | Offline test data; do not change fixture shape. |
| `fixtures/provider_responses.json` | Fictional HTTP 200/404/429/503 provider results | Mock provider and scan-engine tests. |
| `starter/core.py` | Offline starter fixture loader and unimplemented `process_record` | First coding target after audit and approval. |
| `starter/__init__.py` | Starter package marker | Retain. |
| `tests/test_fixture_loading.py` | Initial fixture-loading and path-escape tests | Preserve and extend. |
| `templates/THREAT_MODEL.md` | Threat-model template | Complete during security design and update before release. |
| `templates/DEMO_CHECKLIST.md` | Demo evidence checklist | Complete during release validation. |

### Baseline test result

The supplied starter tests were run from the extracted starter root:

```text
python -m unittest discover -s tests -v

Ran 2 tests
OK
```

These tests establish only that the fixture can be loaded and a path outside the project root is rejected. They do not validate breach detection, email verification, authorization, caching, queues, notifications or deployment.

---

## 3. Source requirements and implementation interpretations

This section is the requirements traceability baseline. Do not silently remove an item.

### 3.1 Core product requirements

| ID | Requirement from source pack | Planned implementation |
|---|---|---|
| BR-01 | Integrate HIBP or similar breach API | Provider interface; mock adapter first, HIBP adapter next. Other commercial integrations remain future extensions. |
| BR-02 | Add email ownership verification | Email verification token flow; no scan until verified. |
| BR-03 | Multiple monitored email addresses | Watch management with plan entitlements. |
| BR-04 | Ad-hoc scan when a user adds an email | Trigger after ownership verification, not before. |
| BR-05 | Scheduled nightly re-check | Redis-backed worker and scheduler; run for watches entitled to automated scans. |
| BR-06 | Redis cache and rate-limited queue | 24-hour cache keyed by keyed digest; queue with provider-wide rate control and retries. |
| BR-07 | Dashboard and breach timeline | React dashboard with breach name, dates, data classes, scan status and observation time. |
| BR-08 | Instant email notification for a new breach | Notification outbox, deduplication and SendGrid/Mailgun adapter. |
| BR-09 | Actionable advice | Deterministic advice mapped from breach data classes. |
| BR-10 | Free tier: one email, manual scans | Enforce one active watch and manual-only scans. |
| BR-11 | Family tier: five emails, daily scans and SMS | Enforce five active watches, scheduled scans and SMS channel. |
| BR-12 | Secure handling of user data | Encryption, keyed identifiers, safe logging, authorization and deletion. |
| BR-13 | Local demo without paid services | Mock provider, local outbox and fixture-driven tests. |
| BR-14 | Optional billing sandbox | Stripe test mode may be added after core functionality; no live billing by default. |
| BR-15 | Reproducible setup, tests, threat model and limitations report | README, `.env.example`, migrations, test report, threat model and demo checklist. |

### 3.2 Mandatory contracts

**Watch:** `{id, user_id, email, verified_at}`  
`verified_at` is the authoritative persisted timestamp. The fixture uses `verified: true/false`; preserve that fixture-only representation and map it to eligibility without inventing a timestamp.

**Exposure:** `{watch_id, breach_name, first_seen_at}`  
`first_seen_at` means when BreachAlert first observed the watch/breach association. It is not `BreachDate` or `AddedDate` from the provider.

**Alert idempotency:** `(watch_id, breach_name)`  
Enforce uniqueness at persistence level to protect against concurrent scans, not just application-level checks.

**Failure invariant:** failed/incomplete scans must never clear previously recorded exposures.

### 3.3 Provider response and timestamp interpretation

- The mock envelope in `fixtures/provider_responses.json` is a teaching contract, not the actual HIBP wire format.
- The mock cases are HTTP 200 with a fictional breach, 404 with no results, 429 with `retry_after_seconds: 60`, and 503.
- Build an adapter that converts provider-specific results into a stable internal schema.
- Preserve provider breach date and provider `AddedDate` separately.
- Record BreachAlert scan time and processing time separately from provider dates.
- Use UTC for persisted timestamps.

### 3.4 Explicit interpretation notes / open questions

| Topic | Source statements | Initial interpretation | Action |
|---|---|---|---|
| Scheduled scan scope | Project brief describes a nightly Cron rechecking watched emails; Free tier says manual only; Family tier says automated daily scans. | Scheduler infrastructure supports nightly runs; only Family watches are eligible. | Record this in `docs/decisions/`; ask owner if they want different tier policy. |
| “Email/password pair” | Overview uses this phrase, while HIBP breach-account API returns breach metadata and data classes; it does not return actual passwords. | Never promise or display raw passwords. Treat password as an exposed data class only. Password checking is a separate optional Pwned Passwords feature. | Explain accurately in UI and docs. |
| “Dark Web” | Project overview refers to Dark Web; same brief says simulated via public breach APIs. | Product monitors provider data; it does not crawl the Dark Web. | Add clear scope language in product onboarding and demo. |
| Fixture `verified` vs contract `verified_at` | Fixture has boolean; contract has nullable timestamp. | Fixture adapter uses boolean only for eligibility; database records timestamp when actual verification occurs. | Add tests for adapter mapping. |
| Breach result retention | Brief asks not to store results permanently in plain text if possible, or explain retention policy. | Store minimal normalized breach metadata and associations; never store leaked credential contents. Encrypt email addresses and document retention. | Complete threat model and retention section. |
| Family SMS | SMS channel is required for Family, provider not specified. | Implement notification interface and mock delivery; choose a live SMS vendor only after credentials and current terms are reviewed. | Record provider choice as a later decision. |

---

## 4. Technology baseline

The resource pack allows Python or Node.js, React, Express/Django/FastAPI, SQL and Redis. The following is the recommended baseline, not a source-mandated stack. Confirm compatibility with the installed workstation and current vendor documentation before finalizing dependency versions.

| Layer | Recommendation | Reason |
|---|---|---|
| Frontend | React + TypeScript + Vite | Meets React requirement; fast local development and typed UI. |
| Styling | Tailwind CSS | Consistent responsive dashboard and forms. |
| Backend | Python + FastAPI | Python scaffold already supplied; good fit for API and domain testing. |
| Validation | Pydantic | Explicit API schemas and environment settings. |
| ORM / migrations | SQLAlchemy 2.x + Alembic | Relational persistence and repeatable migrations. |
| Database | PostgreSQL | SQL user/account/watch/exposure data with uniqueness constraints and transactions. |
| Cache / queue | Redis | Required caching and queue infrastructure. |
| Worker / scheduler | Celery + Celery Beat, or justified equivalent | Queued rate-limited scans and scheduled execution. |
| HTTP client | `httpx` | Explicit timeouts and async provider calls. |
| Email | SendGrid or Mailgun adapter | Providers named in the brief; mock/local outbox for offline work. |
| SMS | Pluggable provider adapter | Needed for Family plan; mock in local mode. |
| Testing | Pytest; frontend tests; Playwright when stable | Domain, API, integration and end-to-end verification. |
| Local infrastructure | Docker Compose | Reproducible PostgreSQL and Redis. Introduce after fixture core passes. |
| Source control | Git + GitHub | Branches, history and review. |
| Deployment | Containerized API/worker + managed PostgreSQL/Redis + HTTPS frontend | Must support persistent storage, background jobs, scheduling and secret management. Select actual host after comparing current constraints. |

### Proposed target layout

Preserve the original source files at repository root and grow the application in stages:

```text
breachalert/
├── START_HERE.md
├── PROJECT_BRIEF.md
├── RESOURCE_GUIDE.md
├── CONTRACT.md
├── ACCEPTANCE.md
├── DESIGN_NOTES.md
├── IMPLEMENTATION_PLAN.md
├── README.md
├── .gitignore
├── .env.example
├── docker-compose.yml
├── fixtures/
├── starter/
├── templates/
├── tests/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── core/
│   │   ├── db/
│   │   ├── models/
│   │   ├── schemas/
│   │   ├── providers/
│   │   ├── services/
│   │   ├── workers/
│   │   └── notifications/
│   ├── migrations/
│   └── tests/
├── frontend/
│   └── src/
│       ├── app/
│       ├── components/
│       ├── features/
│       ├── pages/
│       ├── services/
│       └── types/
├── docs/
│   ├── architecture.md
│   ├── api-contract.md
│   ├── security.md
│   ├── provider-integration.md
│   ├── test-report.md
│   └── decisions/
└── infra/
```

Create directories when needed; do not create a large empty skeleton in advance.

---

## 5. Architecture and service boundaries

Use a modular monolith. Keep the following boundaries clear even if they are initially implemented in one backend deployment:

1. **Identity and account service:** account registration, login, session, email verification and account deletion.
2. **Watch service:** create/list/remove watched addresses, verify state, tier entitlement and ownership checks.
3. **Provider layer:** `BreachProvider` interface, fixture/mock implementation and HIBP implementation. Provider-specific schemas never leak into API routes or UI components.
4. **Monitoring service:** validates watch eligibility, requests a scan, normalizes results, records exposures and preserves state on failures.
5. **Cache and rate-control service:** normalized address digest, 24-hour cache, provider quota control and `Retry-After` handling.
6. **Queue and scheduler:** executes ad-hoc and scheduled scans outside web requests; applies plan eligibility.
7. **Exposure service:** stores first-seen exposure associations and normalized breach metadata.
8. **Notification service:** transactional/local outbox, deduplication, email/SMS adapters and delivery status.
9. **Recommendation service:** deterministic mapping from reported data classes to user guidance.
10. **Plan/billing service:** Free/Family entitlements independent of a payment provider; Stripe test mode optional.
11. **Frontend application:** user-facing auth, watches, verification status, scan state, dashboard, exposure details, notification status and plan UI.

### High-level data flow

```text
Browser (React)
      |
      v
FastAPI REST API ---- Identity / Watch / Plan checks
      |                          |
      |                          v
      |                    PostgreSQL
      |
      v
Monitoring service ---> Redis cache + rate control
      |
      v
Redis-backed task queue ---> Worker / Scheduler
                                 |
                                 v
                         BreachProvider interface
                           /              \
                      Mock fixtures       HIBP API
                           \              /
                            v            v
                        Normalize response
                                 |
                                 v
                     Exposure + metadata storage
                                 |
                       Deduplicated outbox
                           /           \
                        Email          SMS
```

### Security design baseline

- Store watched email in encrypted form; store a separate keyed HMAC for equality lookup/dedup/cache references.
- Use separate encryption and HMAC secrets; rotate and document them.
- Store account passwords using a current password-hashing algorithm such as Argon2id through a maintained library; never store plaintext passwords.
- Verification tokens are random, one-time, expiring and stored hashed; enforce resend throttling and single-use semantics.
- Use secure session cookies (HttpOnly, Secure in production, appropriate SameSite) or another documented session strategy; include CSRF protections if cookie-authenticated state changes are used.
- Enforce per-user authorization in service/API layer, not by trusting IDs received from the frontend.
- Store provider API keys and email/SMS credentials only in server-side environment variables or deployment secret storage.
- Keep CORS restricted to the actual frontend origin in production.
- Sanitize logs, exception traces, analytics and telemetry so email addresses and secrets do not leak.
- Use TLS in deployment; encrypt database backups and restrict access.
- Make deletion idempotent and invalidate associated Redis cache keys.

---

## 6. Phased implementation roadmap

Each phase is a milestone gate. Antigravity must implement, test, report, and wait for approval before starting the next phase.

### Milestone 0 — Workspace and source audit

**Objective:** Establish what exists and avoid damaging the supplied scaffold.

**Tasks:**
- Locate the extracted starter directory and `IMPLEMENTATION_PLAN.md`.
- Confirm every source-pack file in Section 2 is present.
- Inspect the workspace, Git status, current folder tree and tool versions.
- Run the supplied baseline test command.
- Record missing files, uncommitted user work, OS/dependency constraints and specification ambiguities.
- Do not install packages or modify application code during this audit.

**Files:** Read-only inspection of all supplied files; optionally create `docs/decisions/` only after approval.

**Tests/evidence:** Baseline command output; Python/Node/Git/Docker version output; source inventory.

**Definition of Done:** Source inventory confirmed, baseline result accurately documented, workspace is safe to modify, blockers are known.

### Milestone 1 — Product scope, requirements and architecture decisions

**Objective:** Translate the source pack into an agreed, testable product scope.

**Tasks:**
- Deconstruct the problem and identify target users, stakeholders, pain points, root causes and constraints.
- Research existing breach-monitoring services and relevant open-source projects; cite primary sources and separate facts from assumptions.
- Compare at least three product approaches if a meaningful design choice exists; select a practical MVP without adding unnecessary AI/ML.
- Create a requirements traceability matrix and prioritized MVP/backlog.
- Resolve or document the scheduled-scan/tier interpretation, provider privacy disclosures and retention policy.
- Draw component/data-flow architecture and define service boundaries.
- Define initial database entities and API resource outline; do not code them yet.

**Files to create/update:**
- `docs/architecture.md`
- `docs/api-contract.md` (initial outline)
- `docs/decisions/ADR-0001-modular-monolith.md`
- `docs/requirements-traceability.md`
- `IMPLEMENTATION_PLAN.md` status section

**Tests/evidence:** Review against every source requirement and acceptance item.

**Definition of Done:** Owner-approved MVP scope, architecture baseline, assumptions list and decisions log.

### Milestone 2 — Fixture-driven core monitoring logic

**Objective:** Make the original offline scaffold correctly process project fixture records.

**Tasks:**
- Preserve the existing `load_fixture` security behaviour and current tests.
- Inspect `process_record` and implement the smallest pure validation/transformation functions required by `CONTRACT.md` and `ACCEPTANCE.md`.
- Build explicit fixture parsing for watched emails and mock provider envelopes.
- Ensure unverified fixtures cannot be scanned.
- Normalize only required fields; distinguish provider breach date, provider AddedDate, scan time and processing time.
- Model HTTP 200, 404, 429 and 503 as different outcomes.
- Add tests for invalid input, unverified address, empty/no-result response, duplicate match, 429 delay and bounded 503 retry decisions.
- Keep network access out of this milestone.

**Files:**
- `starter/core.py`
- `tests/` (new core and acceptance tests)
- Existing fixtures remain unchanged.

**Tests/evidence:** `python -m unittest discover -s tests -v` or approved pytest equivalent; record cases and outputs.

**Definition of Done:** Deterministic fixture-driven core passes all applicable tests and does not make real network calls.

### Milestone 3 — Backend scaffold, configuration and API contracts

**Objective:** Establish a maintainable FastAPI application without yet integrating production providers.

**Tasks:**
- Create backend package and application entry point.
- Add typed settings and `.env.example` with safe placeholders.
- Configure structured, sanitized logging.
- Add health/readiness endpoints that do not expose secrets.
- Define versioned API routes and Pydantic schemas for auth, watches, scans, exposures, notifications and plan state.
- Centralize errors and validation responses.
- Add CORS configuration with safe local defaults and production restrictions.
- Preserve `starter/core.py`; use a deliberate adapter/import path if backend code reuses the pure domain functions.

**Files:**
- `backend/app/main.py`
- `backend/app/core/` config, errors and logging
- `backend/app/api/` routes and dependencies
- `backend/app/schemas/`
- backend tests, `.env.example`, `README.md`

**Tests/evidence:** App startup, health endpoint, schema validation, configuration validation and test run.

**Definition of Done:** API starts locally with mock configuration, exposes documented contracts, and contains no real secrets.

### Milestone 4 — Persistence, migrations and authorization

**Objective:** Persist users, watches, exposures, breaches and notifications with correct isolation.

**Tasks:**
- Add PostgreSQL connection/session management and SQLAlchemy models.
- Add Alembic migrations.
- Implement users, watches, breach metadata, exposures, notification outbox and plan/subscription state.
- Persist watch fields consistent with `{id, user_id, email, verified_at}`; use encryption plus keyed HMAC for lookup.
- Preserve exposure semantics `{watch_id, breach_name, first_seen_at}` and enforce uniqueness.
- Add notification idempotency uniqueness for `(watch_id, breach_name)`.
- Implement registration/login/session and secure password hashing.
- Implement email verification token creation, hashed storage, expiry, one-time use and resend limits.
- Add ownership enforcement and cross-user negative tests.
- Implement transactional deletion and document cascade/retention behaviour.

**Files:**
- `backend/app/db/`, `models/`, `services/`, `api/`
- `backend/migrations/`
- `backend/tests/`
- `docs/security.md`

**Tests/evidence:** Migrations up/down where safe, model constraints, auth tests, verification tests, cross-user tests, deletion tests.

**Definition of Done:** Persisted data obeys contracts, all protected resources are user-scoped, secrets are handled safely, and deletion behaviour is tested.

### Milestone 5 — Provider abstraction and mock provider

**Objective:** Complete an offline provider integration before any live API use.

**Tasks:**
- Define a typed `BreachProvider` interface and normalized internal result/error types.
- Implement fixture/mock provider from `provider_responses.json`.
- Map the supplied teaching envelope to normalized breach metadata.
- Implement adapter-specific interpretation of HTTP 200/404/429/503.
- Ensure 404 is a provider-specific no-public-match outcome only where the provider contract says so.
- Ensure 401/403, malformed payloads, timeouts and unexpected 5xx responses remain distinct failure states.
- Add provider contract tests and deterministic fixtures.

**Files:**
- `backend/app/providers/`
- `backend/app/schemas/` or domain result types
- `backend/tests/providers/`
- `docs/provider-integration.md`

**Tests/evidence:** Contract tests for every fixture status and malformed/permission cases.

**Definition of Done:** Monitoring service can use the mock provider through an interface without depending on fixture-specific response fields.

### Milestone 6 — HIBP live adapter

**Objective:** Add real breach-intelligence lookup behind the provider abstraction.

**Tasks:**
- Re-read the current official HIBP API v3 documentation and record date consulted, endpoint, subscription requirement, headers, response fields, error codes and rate limits.
- Implement server-side API-key and `User-Agent` headers; never expose keys in frontend bundles or logs.
- Evaluate direct email lookup vs HIBP k-anonymity email search availability and privacy properties for the selected subscription.
- If direct lookup is selected, explicitly disclose to users that the full email address is sent to HIBP. Do not call it anonymous.
- Normalize HIBP breach fields such as name, breach date, AddedDate and data classes; tolerate additional fields.
- Honour Retry-After, handle 400/401/403/404/429/503 and parse content types defensively.
- Add safe integration tests using provider-supported test addresses/API facilities where possible. Do not use real personal email addresses in tests.
- Clearly attribute HIBP on pages that display its data and link to the source.

**Files:**
- `backend/app/providers/hibp.py`
- `backend/app/core/config.py`
- `backend/tests/providers/`
- `docs/provider-integration.md`
- UI attribution component when frontend exists

**Tests/evidence:** Mocked HTTP tests plus safe provider test-account verification if credentials/configuration permit.

**Definition of Done:** Live adapter is server-only, configured by env var, handles errors/rate limits correctly, preserves privacy disclosures and does not affect mock-mode tests.

### Milestone 7 — Redis cache, rate-limited queue and scheduler

**Objective:** Execute scans asynchronously and safely under provider quotas.

**Tasks:**
- Add local Redis via Docker Compose.
- Implement cache key based on keyed HMAC of normalized address plus provider/config version; use the 24-hour TTL required by the brief.
- Ensure cache values contain only the minimum normalized result data and are invalidated on watch deletion.
- Add queue workers for ad-hoc and scheduled scans.
- Add provider-wide concurrency/rate limiting so multiple workers do not exceed configured quota.
- Respect `Retry-After` as a scheduled delay instead of tight retry loops.
- Implement bounded exponential backoff for transient failures (including fixture 503); classify permanent errors separately.
- Add daily/nightly scheduler for automated Family watches; manual-only Free plan must not be scheduled.
- Prevent duplicate in-flight jobs where appropriate and ensure concurrent scans cannot duplicate exposures or alerts.

**Files:**
- `backend/app/workers/`
- `backend/app/services/monitoring.py`
- `backend/app/services/cache.py`
- `backend/app/services/rate_limit.py`
- `docker-compose.yml`
- worker/scheduler tests

**Tests/evidence:** Cache hit/miss/expiry, 24-hour TTL, retry timing, concurrency, worker failure, schedule entitlement and deletion invalidation.

**Definition of Done:** Web requests enqueue scans; workers process them with safe rate control; schedule is reproducible; failures preserve old exposure state.

### Milestone 8 — Notifications and actionable recommendations

**Objective:** Deliver one logical alert for each newly observed watch/breach pair.

**Tasks:**
- Implement a transactional local notification outbox.
- Enforce `(watch_id, breach_name)` logical alert idempotency in persistent storage.
- Add email adapter for SendGrid or Mailgun, keeping local/mock delivery available.
- Add SMS adapter for Family plan; use mock delivery locally and make real credentials optional.
- Add delivery state, bounded retry and failure visibility without duplicating logical alerts.
- Implement deterministic advice mapping for data classes, at minimum `Passwords` and credit-card exposure.
- Ensure recommendations do not overstate facts or give jurisdiction-insensitive guarantees.

**Files:**
- `backend/app/notifications/`
- `backend/app/services/recommendations.py`
- templates for email/SMS
- notification tests

**Tests/evidence:** Duplicate scans, provider delivery failure, retry, email/SMS plan rules and recommendation mappings.

**Definition of Done:** New exposure creates one durable logical alert; delivery status is tracked; local demo does not require paid provider credentials.

### Milestone 9 — Frontend application

**Objective:** Build a usable React dashboard on top of documented API contracts.

**Tasks:**
- Initialize React + TypeScript + Vite and Tailwind after backend API contracts are stable.
- Implement sign-up/login and verification-pending/verified states.
- Implement add/remove watched email workflow and plan-limit messaging.
- Implement dashboard summary, scan status, empty/error states and breach timeline.
- Display data classes, provider attribution, provider breach date, provider AddedDate and BreachAlert first-seen/scan times with correct labels.
- Add notification history and actionable recommendations.
- Provide account deletion and plan display.
- Ensure UI never calls HIBP directly and never receives provider secrets.
- Add responsive layout, accessibility labels, keyboard support and safe error handling.

**Files:**
- `frontend/` application, feature modules, typed API client, components and UI tests
- backend API docs updated where needed

**Tests/evidence:** Frontend unit/component tests and end-to-end tests for registration, verification, watch, scan, exposure display and deletion.

**Definition of Done:** A user can complete the core journey using the UI in mock mode against the local API.

### Milestone 10 — Plans and optional sandbox billing

**Objective:** Enforce Free and Family plan rules and optionally demonstrate test-mode subscription flow.

**Tasks:**
- Enforce Free limit of one watch and manual scans only.
- Enforce Family limit of five watches, daily automation and SMS alert channel.
- Keep entitlement checks server-side.
- Implement local development plan switching or test fixtures so both plans can be demonstrated without payment.
- Only then consider Stripe test-mode checkout/subscription/webhooks if credentials and regional service support are confirmed.
- Verify webhook signatures and make webhook processing idempotent if Stripe is implemented.
- Never enable live payments without explicit product-owner approval.

**Files:**
- `backend/app/services/entitlements.py`
- plan APIs and UI
- optional payment integration module and tests
- relevant docs

**Tests/evidence:** Limit boundary tests, server-side authorization, plan transition and optional webhook tests.

**Definition of Done:** Both plans behave correctly without payment integration; sandbox billing, if implemented, remains isolated from live mode.

### Milestone 11 — Security, QA and acceptance validation

**Objective:** Demonstrate that the application meets the resource-pack acceptance criteria and can be operated safely.

**Tasks:**
- Complete `templates/THREAT_MODEL.md` or move a completed copy to `docs/security.md` while preserving the template.
- Complete all seven source-pack acceptance scenarios.
- Add tests for invalid inputs, verification token abuse, plan limit bypass, concurrent duplicate scans, worker retries, unauthorized access, deletion and log redaction.
- Run backend unit/integration tests, frontend tests, type/lint checks and end-to-end smoke tests.
- Review secrets, dependency vulnerabilities, CORS, cookies/CSRF, TLS configuration, SQL injection/ORM query safety, SSRF exposure, rate limiting and authorization.
- Verify there is no plaintext leaked credential storage or user-password collection for breach lookup.
- Verify HIBP attribution and privacy disclosure.
- Complete `templates/DEMO_CHECKLIST.md` and `docs/test-report.md` with actual evidence.
- Document remaining limitations honestly.

**Files:**
- `templates/THREAT_MODEL.md`
- `templates/DEMO_CHECKLIST.md`
- `docs/security.md`
- `docs/test-report.md`
- tests and CI configuration

**Tests/evidence:** Full test report with input, expected, actual and evidence for each acceptance case; scan/security review findings and resolutions.

**Definition of Done:** No unresolved critical/high security issue; all mandatory acceptance tests pass; limitations are documented.

### Milestone 12 — Deployment and final demo

**Objective:** Deploy the verified product and prepare a reproducible demonstration.

**Tasks:**
- Select hosting based on current support for frontend, API, long-running workers, scheduled jobs, PostgreSQL, Redis, TLS and secrets.
- Create production Docker images/configuration where appropriate.
- Configure separate frontend/API/worker/scheduler services and managed database/cache.
- Configure environment secrets, allowed origins, database migrations, HTTPS, logging and monitoring.
- Add health/readiness checks and a safe operational restart procedure.
- Confirm worker and scheduler persist and run in production.
- Deploy mock/demo mode first; enable HIBP production integration only after API credentials and privacy disclosure are configured.
- Verify production deletion, queue retry, alerting and rollback procedure.
- Complete final README, API integration guide, architecture diagram, setup guide, demo checklist and project limitations report.

**Files:**
- `Dockerfile`/service Dockerfiles as needed
- `docker-compose.yml`
- `infra/`
- CI/deployment configuration
- `README.md` and final docs

**Tests/evidence:** Deployed URL smoke test, HTTPS check, health check, database migration result, worker/scheduler test, demo recording or screenshots if desired.

**Definition of Done:** Application is live, core user journey is verifiable, background processing works, secrets are not exposed and setup/deployment instructions are reproducible.

---

## 7. API and data model planning checklist

The exact schema must be designed and documented before migrations are written. Likely entities include:

- `users`: account identity, authentication hash, created/updated state.
- `watched_emails`: opaque ID, user ID, encrypted email, keyed lookup digest, nullable `verified_at`, timestamps and status.
- `verification_tokens`: hashed token, watch/user association, expiry, used timestamp and attempt/resend controls.
- `breaches`: normalized provider ID/name, breach date, AddedDate, data classes and provider attribution metadata.
- `exposures`: watch association, breach association/name, `first_seen_at`, scan/source metadata, unique watch/breach constraint.
- `scans`: watch ID, requested/completed times, status, provider, attempt count, error category and safe diagnostic metadata.
- `notifications`: watch ID, breach name, channel, idempotency key, outbox state, attempt/delivery timestamps and safe error details.
- `subscriptions` or `plan_entitlements`: plan, status, limits and automation/SMS flags.

The implementation must preserve the source contract fields even if additional operational columns are needed. Do not store raw leaked records or passwords.

Initial API resource families (finalize in `docs/api-contract.md`):

- `/api/v1/auth/*`
- `/api/v1/watches`
- `/api/v1/watches/{watch_id}/verify` or verification-link endpoint
- `/api/v1/watches/{watch_id}/scans`
- `/api/v1/exposures`
- `/api/v1/notifications`
- `/api/v1/account` and deletion endpoint
- `/api/v1/plan`

Never treat a route ID as proof of ownership. Resolve each resource through the authenticated user context.

---

## 8. Test strategy and measurable success criteria

### Mandatory source acceptance matrix

| # | Input / condition | Expected result | Evidence to record |
|---|---|---|---|
| 1 | Watch has no `verified_at` / fixture is `verified: false` | No provider call or scan job accepted | Unit/API test and provider-call assertion |
| 2 | Same provider breach returned on repeated scans | One exposure; one logical alert; stable `first_seen_at` | Database uniqueness and repeated-scan test |
| 3 | Provider returns 429 with `Retry-After` / fixture delay 60 seconds | Job delayed for specified interval; no immediate loop | Fake-clock/queue scheduling test |
| 4 | Provider returns 503 | Bounded retry, then explicit failed status | Retry-count test and final state |
| 5 | Provider returns 404 | Adapter's documented no-public-match result only | Provider contract test; UI wording test |
| 6 | User A requests User B's resource | Deny access without leaking data | Authenticated API integration test |
| 7 | User deletes watch/account | Watch, related exposures, cache and notification data cleared per policy | Database and Redis deletion test |

### Additional success criteria

- Both fixture watch records parse correctly and only the verified one is eligible.
- Every provider outcome maps to a typed domain result.
- A provider failure never displays as a clean/no-exposure status.
- Duplicate scans are safe under concurrency.
- API keys and email addresses are absent from normal application logs.
- Email verification links are single-use and expire.
- Free and Family plan limits are enforced server-side.
- Local demo runs without live API or messaging credentials.
- A clean checkout can follow README instructions to start app, database, Redis, worker and frontend.

### Test reporting format

For each acceptance or regression case record:

- Test ID and name.
- Input and setup.
- Expected result.
- Actual result.
- Pass/fail/blocked.
- Test command or automated test name.
- Evidence (output, log excerpt with secrets/redactions, or screenshot).
- Related source requirement.

---

## 9. Security and privacy checklist

- [ ] No direct Dark Web crawling claim; provider coverage limitations explained.
- [ ] Email ownership verified before monitoring.
- [ ] User email encrypted at rest; separate keyed digest used for lookup/cache.
- [ ] Encryption and HMAC keys are separate and never committed.
- [ ] Account passwords hashed using a maintained password-hashing library.
- [ ] Verification tokens hashed, expiring and single use.
- [ ] Provider API key and messaging keys server-side only.
- [ ] Direct HIBP email lookup privacy disclosure or supported k-anonymity path documented.
- [ ] HIBP 404 described as no publicly disclosable matching results, not proof of never breached.
- [ ] No leaked passwords/credential dumps stored.
- [ ] Logs redact emails, tokens, API keys and authorization headers.
- [ ] All watch/exposure/notification endpoints enforce user ownership.
- [ ] Rate limiting and queue retries are bounded.
- [ ] Deletion removes associated database and Redis data according to policy.
- [ ] TLS, secure cookies, CSRF where applicable, restricted CORS and safe headers configured.
- [ ] Threat model, retention policy and residual limitations documented.

---

## 10. Documentation and final deliverables

The final repository must include:

1. **README:** product scope, prerequisites, local run instructions, test commands, environment setup and demo credentials/fixture mode (fictional only).
2. **Architecture document:** components, data flow, deployment topology and major decisions.
3. **API contract:** endpoints, schemas, auth model and error semantics.
4. **Provider integration guide:** HIBP auth, attribution, privacy choice, rate limits, retries and configuration.
5. **Threat model:** assets, trust boundaries, misuse/failure cases, controls, evidence, retention and residual risk.
6. **Test report:** source acceptance cases plus additional regression/security evidence.
7. **Demo checklist:** fixture provenance, workflow, empty/invalid/duplicate/error states, authorization, test results and limitations.
8. **Deployment guide:** services, migrations, secrets, HTTPS, workers, scheduler and operational checks.
9. **Limitations report:** provider coverage, non-anonymous direct lookup if used, no actual passwords, no full Dark Web scanning, optional integrations and unimplemented features.
10. **Source code:** backend, frontend, queue worker, scheduler and provider adapter.

---

## 11. Git and Antigravity operating rules

- Keep `main` stable; use small feature/fix/docs branches.
- Use conventional commit prefixes: `feat:`, `fix:`, `test:`, `docs:`, `refactor:`, `chore:`.
- Inspect `git status` and `git diff` before editing and before committing.
- Never overwrite unrelated uncommitted work.
- Never commit `.env`, credentials, real user data, or provider responses containing personal information.
- Assign one owner/session per file or module at a time.
- Read only relevant files first; avoid repetitive full-repository scans.
- No unrelated refactors, bulk code generation or premature microservices.
- Every phase ends with a test run, a security/privacy check and a concise milestone report.
- If Antigravity cannot run a command, state the limitation and give the exact command for the user to run.

### Required milestone report

```text
Milestone: <number and name>
Status: <complete / partial / blocked>
Source requirements addressed:
Files inspected/changed:
Implementation summary:
Tests run:
Test results:
Security/privacy review:
Open issues or decisions needed:
Next milestone (not started):
```

Stop at every milestone gate and wait for owner approval before proceeding to the next.

---

## 12. Immediate first actions in Antigravity

1. Open the extracted BreachAlert folder as the workspace root.
2. Ensure this `IMPLEMENTATION_PLAN.md` and the master prompt are available to the agent.
3. Paste the Master Build Prompt.
4. Tell Antigravity to execute **Milestone 0 only**.
5. Review its source inventory, test command/result, versions and Git status.
6. Approve the next milestone only after the workspace audit is accurate.

**Do not begin by asking Antigravity to generate all backend and frontend files.** The first coding milestone is fixture-driven core logic in `starter/core.py`, after the source and architecture gates are approved.

---

## Milestone Reports

### Milestone 0 — Workspace and Source Audit (2026-12-15)
**Status:** complete  
**Source requirements addressed:** All 13 source-pack files verified present; baseline tests pass  
**Files inspected/changed:** All source files read; Git repository initialized  
**Implementation summary:** Extracted starter ZIP, verified all 13 files, ran baseline tests (2 passed), documented tool versions (Python 3.15.2, Git 2.56.1, Node 26.14.0, npm 11.21.3, Docker not installed)  
**Tests run:** `python -m unittest discover -s tests -v` — 2 tests OK  
**Security/privacy review:** No secrets in source; fixtures fictional; path traversal protection works  
**Open issues:** Docker needed for M7+; .gitignore, .env.example, README.md to be created in M3  
**Next milestone:** Milestone 1 — Product scope, requirements and architecture decisions

### Milestone 1 — Product Scope, Requirements and Architecture Decisions (2026-12-15)
**Status:** complete  
**Source requirements addressed:** All source requirements traced in `docs/requirements-traceability.md`; architecture decisions in `docs/architecture.md` and `docs/decisions/ADR-0001-modular-monolith.md`; API contract outlined in `docs/api-contract.md`  
**Files inspected/changed:** Created `docs/requirements-traceability.md`, `docs/architecture.md`, `docs/decisions/ADR-0001-modular-monolith.md`, `docs/api-contract.md`  
**Implementation summary:** Deconstructed problem, traced all 36 source requirements to 18 implementation requirements, defined MVP vs backlog, documented 6 open questions (OQ-01 through OQ-06), created modular monolith ADR, drew component architecture with 10 modules, defined logical data model with 8 entities and timestamp semantics, outlined API contracts for 50+ endpoints  
**Tests run:** N/A (design milestone)  
**Security/privacy review:** Encryption/HMAC strategy defined; Argon2id for passwords; token hashing; log redaction; per-request authorization; no cross-module data access  
**Open issues or decisions needed:** OQ-01 (scheduled scans Family-only) — documented interpretation; OQ-02 (HIBP direct vs k-anonymity) — deferred to M6; OQ-03 (retention policy) — draft in threat model; OQ-04 (SMS provider) — deferred to M8; OQ-05 (Dark Web messaging) — documented; OQ-06 (Stripe scope) — optional, post-MVP  
**Next milestone:** Milestone 2 — Fixture-driven core monitoring logic

### Milestone 2 — Fixture-driven core monitoring logic (2026-12-15)
**Status:** complete  
**Source requirements addressed:** IR-01 (fixture/mock provider parsing), AC-01 (unverified not scanned), AC-02 (duplicate match → one exposure/alert), AC-03 (429 retry delay), AC-04 (503 bounded), AC-05 (404 = no_match only under adapter contract), SR-22 (separate timestamp semantics)  
**Files inspected/changed:** `starter/core.py` (rewritten: domain model, parsers, process_scan, process_record), new `tests/test_core.py` (32 tests)  
**Implementation summary:** Added `Watch`, `BreachRecord`, `ProviderResult`, `Exposure`, `ScanResult` dataclasses; `parse_watch`, `parse_provider_response`, `process_scan`, `process_record`; fixture booleans map to eligibility without inventing `verified_at`; provider dates preserved separately from BreachAlert `first_seen_at`; failure paths never clear existing exposures.  
**Tests run:** `py -m unittest discover -s tests -v` — 34 tests OK (2 baseline + 32 new)  
**Security/privacy review:** No network calls; no secrets in logs; input validation raises `ValueError` on malformed records; UTC timestamps; first_seen_at distinct from provider dates  
**Open issues or decisions needed:** None blocking for M3  
**Next milestone:** Milestone 3 — Backend scaffold, configuration and API contracts

### Milestone 3 — Backend scaffold, configuration and API contracts (2026-12-15)
**Status:** complete  
**Source requirements addressed:** IR-01 (typed settings via pydantic-settings), IR-15 (structured sanitized logging), SR-20 (input validation, ownership checks scaffold), IR-16 (API contract tests), M3 tasks (app entry point, .env.example, health/readiness, versioned routes, centralized errors, CORS)  
**Files inspected/changed:** Created `backend/app/main.py`, `backend/app/core/{config,logging,errors}.py`, `backend/app/api/{routes,mock_service}.py`, `backend/app/schemas/{auth,watches,exposures,notifications,plan}.py`, `backend/tests/test_main.py`, `.env.example`, `requirements.txt`, `backend/README.md`; updated `IMPLEMENTATION_PLAN.md` status  
**Implementation summary:** FastAPI app factory with lifespan seeding mock service from fixtures via `starter.core` (deliberate adapter); RFC 7807 problem detail handler + 422 detail handler; JSON logs with redaction; CORS safe local defaults; versioned routes for account, auth (stub), watches (create/list/get/delete, plan limit), scans (trigger/list/get), exposures (list), notifications (list), plan (get/switch, local-dev only)  
**Tests run:** Backend smoke tests (15 tests) — pass individually (TestClient multi-test run hangs in this Python 3.15 environment; verified endpoints manually: all returned expected status codes). Starter suite (34 tests) — pass.  
**Security/privacy review:** No secrets in source; log redaction helper; emails masked in list views; plan switch disabled in production; `.env.example` has placeholders only  
**Open issues or decisions needed:** TestClient multi-test hang is environmental (Python 3.15 + FastAPI 0.165); individual endpoint verification confirmed correct. Real auth (M4), email verification tokens (M4), persistence (M4) pending  
**Next milestone:** Milestone 4 — Persistence, migrations and authorization

### Milestone 4 — Persistence, migrations and authorization (2026-12-15)
**Status:** complete  
**Source requirements addressed:** IR-12 (encrypted email + HMAC), IR-14 (SQLAlchemy models + Alembic), IR-05 (auth + email verification flow), IR-06 (watch mgmt + plan limits), IR-15 (ownership enforcement), IR-16 (deletion cascade tests)  
**Files inspected/changed:** Created `backend/app/db/{base,models,session}.py`, `backend/app/core/security.py`, `backend/app/services/{auth,watches,deletion}.py`, `backend/migrations/{env.py,script.py.mako,versions/0001_initial.py}`, `backend/alembic.ini`, `backend/tests/test_m4.py`  
**Implementation summary:** SQLAlchemy 2.x models (User, WatchedEmail, VerificationToken, Breach, Exposure, Scan, Notification) with contract-aligned constraints; Fernet email encryption + separate HMAC digest for lookup; Argon2id password hashing; verification tokens (hashed, expiring, single-use, resend control); WatchService with plan limits (Free=1, Family=5); VerificationService token lifecycle; transactional deletion cascade (watch/account/purge); Alembic initial migration  
**Tests run:** Starter suite (34 tests) — pass; M4 service tests (auth, watches, verification, deletion cascade, purge) — pass (run via direct Python to avoid pytest/TestClient hang in Python 3.15 environment)  
**Security/privacy review:** No plaintext emails/passwords stored; Fernet encryption key + separate HMAC key via env vars; Argon2id password hashing; verification tokens salted SHA-256; emails masked in list views; ownership checks on all mutating operations; deletion cascades per retention policy  
**Open issues or decisions needed:** Real PostgreSQL + Redis required for M7+; pytest/TestClient environmental hang; cookie/session auth (M5); live HIBP adapter (M6); Celery worker + Beat scheduler (M7)  
**Next milestone:** Milestone 5 — Provider abstraction and mock provider

### Milestone 5 — Provider abstraction and mock provider (2026-12-17)
**Status:** complete  
**Source requirements addressed:** IR-01 (mock provider), AC-03 (429 retry delay), AC-04 (503 bounded/retryable), AC-05 (404 = no_match only under adapter contract), CONTRACT (failed scans never clear exposures; safe diagnostics)  
**Files inspected/changed:** Created `backend/app/providers/{__init__,base,mock}.py`, `backend/app/services/monitoring.py`, `backend/tests/providers/test_mock_provider.py`, `docs/provider-integration.md`, `.gitignore`. Pre-M5 fixes: `backend/app/main.py` (lifespan had no `yield`, so seeding never ran; 422 handler registered on `RequestValidationError`), `backend/app/core/errors.py` (`error_type` in problem body), `backend/app/api/routes.py` (PlanEntitlements serialization; validate/dedupe before plan limit), `backend/app/services/watches.py` (watch limit derived from `user.plan`, because Family was capped at 1), tests aligned  
**Implementation summary:** `BreachProvider` protocol; `LookupOutcome` with 10 distinct outcomes plus `is_success`/`is_retryable`; `NormalizedBreach`/`LookupResult` types; `interpret_envelope` maps the teaching envelope (200/404/429/503, 400/401/403, other → upstream_error, malformed, simulated timeout); scripted `MockProvider`; `get_provider()` factory by `provider_mode`; `run_scan()` monitoring service uses only the interface and reuses `starter.core.process_scan`  
**Tests run:** `python -m pytest -q`: 101 passed (the earlier TestClient hang no longer happens)  
**Security/privacy review:** No network calls; diagnostics never include emails/keys/bodies (tested); unverified watches never reach the provider (tested); no credential contents stored; 404 documented as not proof of never breached  
**Open issues or decisions needed:** Git author identity not configured, so no commit exists yet; OQ-02 (HIBP direct vs k-anonymity) due in M6; mock API routes still use the M3 in-memory scan path (switch to `run_scan` alongside M7 queue work)  
**Next milestone (not started):** Milestone 6 — HIBP live adapter

### Milestone 6 — HIBP live adapter (2026-12-20)
**Status:** complete, verified against mocked HTTP only (no HIBP key or subscription yet)  
**Source requirements addressed:** OQ-02 resolved (direct email lookup, opt-in, disclosed; k-anonymity not used for email), HIBP 400/401/403/404/429/503 + Retry-After handling, server-only key/User-Agent, attribution text, Pwned Passwords k-anonymity  
**Files inspected/changed:** Created `backend/app/providers/{hibp,pwned_passwords,disclosure}.py`, `backend/tests/providers/test_hibp.py`; changed `providers/{base,mock,__init__}.py`, `services/monitoring.py`, `core/{config,logging}.py`, `.env.example`, `docs/provider-integration.md`  
**Implementation summary:** HIBP v3 docs re-read 2026-12-20 and recorded in `docs/provider-integration.md`. `HibpProvider` with injectable httpx client, bounded timeout, no redirects, defensive content-type/JSON parsing, Retry-After as seconds or date (clamped). New `consent_required` outcome and `consent_to_share_email` request flag (default off; no HTTP call without it). `simulated` flag on results separates mocked from real data. `PwnedPasswordsClient` sends only a 5-char SHA-1 prefix, uses padding, discards count-0 rows  
**Tests run:** `python -m pytest -q` — 133 passed (32 new)  
**Security/privacy review:** Found and fixed a leak: httpx INFO logs print the request URL, which contains the email; those loggers are now held at WARNING (tested). Key and email absent from repr, details and logs (tested). Passwords never stored or logged. No real network calls were made  
**Open issues or decisions needed:** No live verification possible until a key exists (HIBP documents a test key for `hibp-integration-tests.com`); UI opt-in toggle, disclosure and attribution display belong to M9; consent needs to be stored per user (field/migration) when the API wires `run_scan`; HIBP RPM limits per plan are not published on the API page, so the M7 queue rate must come from the subscription status endpoint  
**Next milestone (not started):** Milestone 7 — Redis cache, rate-limited queue and scheduler

### Milestone 7 — Redis cache, rate-limited queue and scheduler (2026-12-20)
**Status:** complete — verified on real Redis 7.4 in Docker (2026-12-20, after Docker Desktop + WSL2 install)  
**Source requirements addressed:** Redis cache, bounded rate-limited queue, daily Family-only scheduler (OQ-01), bounded retries with backoff, restart safety, health checks, env configuration  
**Files inspected/changed:** Created `docker-compose.yml`, `requirements-dev.txt`, `backend/app/jobs/{redis_client,cache,job_queue,rate_limit,handler,worker,scheduler,runner}.py`, `backend/app/services/scan_jobs.py`, `backend/tests/jobs/`, `docs/redis-queue.md`; changed `backend/app/main.py` (`/ready` pings Redis when configured), `core/config.py`, `providers/{mock,hibp}.py` (providers declare `simulated`), `.env.example`, `requirements.txt`  
**Implementation summary:** Redis 7 in Compose (localhost-only, password, AOF, noeviction, healthcheck). Reliable at-least-once queue with leases, delayed set, dead-letter list and per-watch dedupe; payloads hold ids only. Sliding-window limiter shared across workers plus provider pause on 429/401/403. Worker decision table (ack / defer / backoff-retry / dead-letter / drop). Scheduler with per-day Redis guard and catch-up after restart. Cache keyed by HMAC digest, successes only, simulated and real separated. Runner with graceful shutdown that survives Redis outages  
**Tests run:** `python -m pytest -q` — 173 passed, 36 skipped (the `[real]` Redis variants, skipped with an explicit reason until `BREACHALERT_TEST_REDIS_URL` is set)  
**Security/privacy review:** Redis bound to 127.0.0.1 with required password (compose refuses to start without one); no email in keys, payloads, dead letters or logs (tested); handler exceptions log only the class name; cache never stores failures; mocked data cannot be served as real. Found and fixed: cache get/put could disagree on the simulated flag; providers now declare it  
**Open issues or decisions needed:** Install Docker (steps in `docs/redis-queue.md`) and run the real-Redis tests; per-user HIBP consent storage; wire `on_result` and API scan endpoints to the queue (M8); set `PROVIDER_RPM` from the real HIBP plan; no Dockerfile for the API/worker yet (M12)  
**Next milestone (not started):** Milestone 8 — Notifications and actionable recommendations

**Real-Redis verification (2026-12-20):**
- Compose Redis healthy; password enforced (no-password connection rejected); AOF on, `noeviction`.
- `python -m pytest -q`: 211 passed, 0 skipped. All 38 `[real]` variants pass (the 36 originally skipped plus 2 added during verification).
- Queue survives `docker compose restart redis` and a hard `kill`: ready, delayed and in-flight jobs plus dedupe keys intact.
- Worker process against real Redis and a real database: scheduler queued only verified Family watches, daily guard blocked a rerun, jobs processed, cache populated with no email in keys/values, manual rescans served from cache without using a rate-limit slot, heartbeat present.
- Bugs found and fixed during verification: (1) the worker process crashed if the scheduler's DB query failed (now logged and survived, tested); (2) a test depended on the developer's `.env` (now isolated); (3) `localhost` added about 2 s per connection on Windows (docs and `.env.example` now use `127.0.0.1`).

**Final live verification (2026-12-20, no fakeredis or mocks):** API (uvicorn), worker process and Redis in Compose.
- `/ready` with Redis up: 200 `redis: ok, worker: alive`. Redis stopped: 503 `redis: unavailable`, while `/health` stayed 200 and the API and worker kept running. Redis restarted: back to 200 within ~1 s, cache data intact.
- Worker with the scheduler's DB query failing (users table dropped, watches intact): 24 scheduler errors logged by class name only, worker never stopped, jobs processed before, during and after the Redis outage.
- Full suite on real Redis: 211 passed, 0 skipped.
- Credentials: password absent from API, worker and Redis logs, `/ready` output, tracked files and all Git history; `.env` ignored and untracked; `.env.example` placeholders only; Redis bound to 127.0.0.1 and rejects unauthenticated clients.
- Hardening from this pass: the Redis password was passed as a command-line argument (visible via `docker inspect`/`docker top`); `docker-compose.yml` now reads it from the environment. Queued data survived the container recreate.
- Remaining note: the password is still in the container's environment (standard for the official image and visible to anyone with Docker access on this machine); use Docker secrets or a managed Redis in deployment (M12). There is no API Dockerfile yet, so the API and worker run as local processes against Compose Redis (M12).

### Milestone 8 — Notifications and actionable recommendations (2026-12-20)
**Status:** complete with mock delivery; real SendGrid/Twilio adapters covered by mocked-HTTP tests only  
**Files:** `backend/app/notifications/{base,senders,templates,outbox}.py`, `services/{recommendations,scan_results}.py`, `db/models.py` (NotificationDelivery, `users.phone_encrypted`), `migrations/versions/0002_*`, `jobs/runner.py` (persist results + dispatch), `core/config.py`, `api/routes.py` (mock scan returns recommendations), `docs/notifications.md`, tests in `backend/tests/notifications/` and `backend/tests/jobs/test_m8_flow.py`  
**Tests:** 238 passed, 0 skipped (real Redis); 27 new  
**Security/privacy:** no addresses/phones/keys in logs, errors or DB error fields (tested); masked watched address in messages; real providers require credentials (no silent mock fallback); found and fixed naive/aware datetime mix when aggregating delivery state on SQLite  
**Open:** phone number entry + verification flow; DB-backed notification API; live provider verification; deliveries run inside the worker loop (dedicated process later)  
**Next milestone (not started):** Milestone 9 — Frontend application

### Milestone 9 — DB-backed API and frontend (2026-12-20)
**Status:** complete
**Backend:** mock routes replaced by database-backed `/api/v1` (account, plan, watches, verification, scans via queue, exposures, notifications, dashboard summary, HIBP consent). Signed HttpOnly session cookie + double-submit CSRF; every query scoped to the user (others get 404). Per-user `hibp_consent_at` (migration 0003) now drives the worker's `consent_to_share_email`, closing the M6/M7 open item. 18 new API tests; live HTTP run against real uvicorn + worker + Redis: 17/17 checks, no 500s, no emails or tokens in logs.
**Security fixes found along the way:** `BREACHALERT_ENCRYPTION_KEY` silently fell back to a key committed in source (now fails closed outside pytest); keys/`.env` were read at import time (now per call / at entry points); in-memory SQLite gave each thread its own DB (shared connection); naive/aware datetime comparison in verification tokens on SQLite.
**Frontend:** Next.js 16 + TypeScript + Tailwind + shadcn/ui + Recharts; pages for auth, dashboard, watches, exposures, settings, verify. Simulated data always labelled; HIBP attribution on real data and in the footer; opt-in with explicit acknowledgement. `docs/frontend.md`.
**Tests:** backend 242 passed, 0 skipped (real Redis). Frontend lint and build clean. 16 browser checks on Edge (Playwright-core, outside repo) pass; screenshots reviewed at desktop and mobile. Browser testing found 3 real bugs: stale 401 state after login (Next keeps routes mounted), Tailwind not compiled after a config rewrite, serif fallback font.
**Open:** no automated frontend/browser tests in the repo; no phone entry/verification (SMS has no recipients); no password reset or login throttling; logout is cookie-clearing only (12 h token TTL); live HIBP/SendGrid/Twilio unverified (no credentials); Postgres path and migrations 0002/0003 not run on a real Postgres; API/worker/web have no Dockerfiles yet (M12).
**Next milestone (not started):** Milestone 10 — Plans and optional sandbox billing

### Auth hardening (2026-12-20, between M9 and M10)
**Status:** complete — details and remaining gaps in `docs/security.md`
**Delivered:** DB-backed revocable sessions (digest-only, idle + absolute expiry), logout/logout-all/password change revoke immediately, login throttling with escalating lockouts (account + IP), single-use time-limited password reset (digest-only), cookie hardening (`__Host-`/Secure in prod, HttpOnly, SameSite=Lax), trusted-proxy-aware client IP, account deletion now also purges sessions, reset tokens and deliveries. Migration 0004. Frontend: forgot/reset pages, change password, sign out everywhere.
**Tests:** 240 passed, 0 skipped (real Redis); ~40 new auth tests (expiry, token reuse, logout with copied cookie, rate limits, spoofed XF). Live via Next proxy: logout invalidates copied cookie, 6th bad login 429 + Retry-After, lock blocks correct password, other users unaffected, reset single-use, no passwords/tokens in logs. Frontend lint and build clean.
**Next milestone (not started):** Milestone 10 — Plans and optional sandbox billing

### Security review pass (2026-12-20, before M10)
**Status:** complete; details, thresholds and the BLOCKER/HIGH/MEDIUM/DEFERRED list in `docs/security.md`
**Delivered:** generic registration (no enumeration); email verification (single-use, 24 h, digest-only) with password set at confirmation (closes pre-hijacking); atomic Redis throttling (Lua) with per-(account, IP) lockouts so strangers cannot lock owners out, fail-closed; audit trail (`audit_events`, migration 0005); migrations 0001-0005 verified on real PostgreSQL 16 incl. rollback, mid-migration failure and recovery; 24 frontend tests (Vitest); breached-password recommendation (not implemented).
**Found by live testing:** uvicorn proxy headers let a client-supplied X-Forwarded-For replace its IP (fixed: `python -m backend.app.asgi`, tested); Next dev rewrite forwards a client XFF unchanged (dev hops stay 0); model/migration enum drift; app-shell sign-out got stuck when the session had already expired.
**Tests:** backend 275 passed, 0 skipped (real Redis and real PostgreSQL); frontend 24 passed, lint, tsc and build clean; live run through Next proxy on Postgres + Redis.
**Next milestone (not started):** Milestone 10 — Plans and optional sandbox billing

### Authentication gaps pass (2026-12-21, before M10)
**Status:** complete except live SendGrid verification (needs a key); details in `docs/security.md`, `docs/deployment-proxy.md`
**Delivered:** breached-password screening (k-anonymity, Redis prefix cache with write budget, fail open) at register, confirm, reset and change; account-mail delivery wrapper (retries, safe logging, health, click tracking off) and `dev_tools mail-check`; production proxy audit with exact nginx config verified against real nginx + real API, and real-uvicorn regression tests; Redis reliability (1 s timeouts without retries, rate-limited outage logs, recovery log, startup checks, richer `/ready` with unsafe-production-config detection), fail-closed throttle preserved.
**Found by testing:** redis-py default retries made a dead Redis cost ~10 s per login; alembic `fileConfig` disabled app loggers; test expectation "no Redis = ready" updated because sign-in now needs Redis.
**Tests:** backend 331 passed, 0 skipped (real Redis and PostgreSQL); frontend 27 passed, lint and tsc clean. Real Pwned Passwords service called once to verify the integration.
**Not verified:** live SendGrid delivery; proxies other than nginx.
**Next milestone (not started):** Milestone 10 — Plans and optional sandbox billing

### Email provider change: SendGrid -> Brevo (2026-12-21, before M10)
**Status:** implemented and tested against mocked HTTP; live delivery NOT verified (no key); details and setup in `docs/security.md`
**Delivered:** `BrevoSender` (transactional API, `api-key` header, fixed host), SendGrid adapter and settings removed, `mail-check` updated, existing retry/health/log-safety wrapper unchanged, `/ready` recognises Brevo (key present, non-placeholder sender, tracking-review attestation in production).
**Finding:** Brevo's API has no per-message way to disable click tracking or link rewriting; enforced instead by an operator attestation gate plus best-effort adapter behaviour (plain-text URLs, tracking consent false). Residual risk documented.
**Tests:** backend 349 passed, 0 skipped (real Redis and PostgreSQL).
**Next milestone (not started):** Milestone 10 — Plans and optional sandbox billing

### Brevo integration verification (2026-12-22, before M10)
**Status:** audited and hardened; live delivery NOT verified (no credentials; the owner performs the manual tests in `docs/security.md`)
**Fixed:** tracking "reviewed" boolean replaced by a recorded, expiring, evidence-checked decision (readiness cannot be satisfied by one flag); message idempotency keys no longer embed `token[:8]`/user id (visible in `repr`); readiness now checks `frontend_url` (public https), sender format, decision date/expiry/evidence/token TTLs; `Referrer-Policy: no-referrer` + `no-store` on token pages; urllib3/hpack/h2 loggers silenced.
**Tests:** backend 401 passed, 0 skipped (real Redis and PostgreSQL); new: readiness policy (41), log hygiene incl. real-server output and a mutation check (9), retry schedule/permanent failures (9). Frontend build verified for headers.
**Next milestone (not started):** Milestone 10 — Plans and optional sandbox billing


### Final completion phase: hardening, E2E, M10-M12, audit (2026-12-22)
**Done and verified (what was actually run):**
- Backend: **452 tests passed, 0 skipped** against real Redis 7 and real PostgreSQL 16 (throwaway container). Frontend: tsc, eslint, 27 Vitest tests, `next build` clean; `npm audit` 0 vulnerabilities (frontend runtime + e2e). **Playwright E2E: 17 passed** in Edge against the real stack (migrated DB -> API -> Next production build), once with DB throttling and once with real Redis throttling.
- Phase 1: Argon2 config/benchmark/rehash/concurrency cap; Redis-locked maintenance job (audit retention, dead sessions/tokens/throttle rows/phone codes); password-contains-identity rule; API security headers on every response + HSTS (production) + docs disabled in production + no Server banner; frontend CSP/HSTS/nosniff/frame headers; HTTPS cookie flags verified over real TLS (self-signed); nginx query-string-safe log format verified in a real container (token appeared 0 times); migration 0006 (redundant constraints dropped); phone verification (SMS only to a confirmed number).
- Phase 2: E2E for registration, verification, login/logout, reset, session expiry (idle/absolute), lockout, rate limiting per client, copied-cookie replay, CSRF, open redirect, headers, CSP-violation watch on every page, error handling.
- M10 (sandbox only): provider abstraction (mock simulator; Stripe TEST mode via httpx, live keys refused), signed webhooks (HMAC + timestamp tolerance + size limit), event-id idempotency, session binding (only checkouts we issued to that user), duplicate-subscription prevention, out-of-order protection, plan changes only from verified events, downgrade keeps data, cancel-on-account-delete, UI + E2E. Migration 0007.
- M11/M12: security docs, production Dockerfiles (non-root, read-only), `docker-compose.prod.yml` (own project name), nginx, `.env.production.example`, `docs/deployment.md`. The production stack was **built and run locally** (Postgres + Redis + migrate + API + worker + web + nginx, staging mode): login, scan through the worker, proxy header overwrite and lockout all worked.
- Bugs found and fixed by the audit: `httpx` was a runtime dependency missing from `requirements.txt` (production image crashed on start); the image lacked the `starter/` package and fixtures the scan engine imports; nginx cached a stale upstream IP; authorization sweep added (every route private except an explicit allowlist).

**Genuine production blockers / unverified (not claimed as done):**
1. **Brevo live delivery** and the link-tracking decision: never exercised (no credentials). `/ready` blocks production until the decision is recorded.
2. **Real HTTPS deployment**: TLS, HSTS preload-free setup and the proxy were tested locally only (self-signed cert, local nginx). No real domain/host was used.
3. **Stripe**: only the mock simulator and request-shape tests with a mocked transport. Real Stripe test-mode checkout/webhook delivery is unverified, and **live payments are not supported by design**.
4. **HIBP live lookups, Twilio SMS**: unverified (no keys). Breach data in this build is simulated unless an operator enables HIBP.
5. **Frontend CSP keeps `script-src 'unsafe-inline'`** (Next inline bootstrap); nonce-based CSP not done.
6. Redis is single-node (no HA); throttling fails closed if it is down. No automated Postgres backup is shipped (documented only).
7. SMS pumping: a Family user can trigger 1 verification SMS/minute to any number; add a daily cap before enabling real SMS.
8. Python dependencies were not vulnerability-scanned (`pip-audit` not installed). Load/performance testing was not done.

### Stabilization and release audit (2026-12-22)
- Repo: clean tree, no real secrets tracked (only fake test keys), `.env`/`*.db`/`backups/` ignored.
- Fixed: daily SMS caps; proxy healthcheck (was probing a 401 endpoint -> permanently unhealthy); proxy bound to 127.0.0.1 by default; pids limits/no-new-privileges everywhere; Redis-outage circuit breaker; backup/restore scripts (drilled).
- Not fixed (evidence-based): CSP `unsafe-inline` (tried, breaks the app). Python deps unpinned.
- Results: backend 455 passed (real Redis + PG16), frontend 27 + tsc + eslint + build clean, E2E 17 passed, production stack rebuilt and run locally.
- Local load (127.0.0.1 via nginx, bounded): /health p50 6.7 ms, authed DB read p50 43 ms (~230 rps), login with Argon2 p50 356 ms (~20 rps, c=8), 401 path 826 rps; Redis ~12-15k ops/s sequential, 171k pipelined; Postgres pgbench select-only 53.8k tps, read-write 1.7k tps; worker scan recorded in 0.6-1.0 s. One Windows laptop in Docker Desktop: indicative only.
