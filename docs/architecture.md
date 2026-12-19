# BreachAlert Architecture Document

**Version:** 1.0  
**Date:** 2026-12-15  
**Status:** Draft — Milestone 1 Baseline  
**Author:** Technical Lead

---

## 1. System Overview

BreachAlert is a privacy-conscious personal data breach monitoring web application. Users register email addresses, prove ownership, and receive notifications when those addresses appear in known breach datasets from configured intelligence providers (initially Have I Been Pwned via mock adapter, then live HIBP).

### 1.1 High-Level Goals
- **Privacy-first:** Encrypt emails at rest; keyed HMAC for lookups; no raw breach data storage
- **Reliability:** Queue-based async processing; bounded retries; failed scans never erase known exposures
- **Plan-aware:** Free (1 email, manual) vs Family (5 emails, daily auto-scans, SMS)
- **Observable:** Clear timestamps (breach date, provider AddedDate, scan time, first_seen_at)
- **Testable:** Mock provider for offline development; deterministic fixtures

### 1.2 Non-Goals (MVP)
- Full Dark Web crawling (simulated via public APIs only)
- Pwned Passwords k-anonymity integration
- Live billing (Stripe test-mode optional, post-MVP)
- Multiple commercial providers (HIBP only for MVP)

---

## 2. Component Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                            BROWSER (React + TS)                             │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐     │
│  │  Auth    │  │ Watches  │  │Dashboard │  │ Notifs   │  │ Account  │     │
│  │  Pages   │  │  Pages   │  │  Pages   │  │  Pages   │  │  Pages   │     │
│  └────┬─────┘  └────┬─────┘  └────┬─────┘  └────┬─────┘  └────┬─────┘     │
│       │             │             │             │             │            │
│       └─────────────┴─────────────┴──────┬──────┴─────────────┘            │
│                                          │                                   │
│                              ┌───────────▼───────────┐                       │
│                              │   Typed API Client    │                       │
│                              └───────────┬───────────┘                       │
└──────────────────────────────────────────│──────────────────────────────────┘
                                           │ HTTPS / REST
                                           ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                        FASTAPI BACKEND (Modular Monolith)                   │
│  ┌────────────┐ ┌──────────┐ ┌───────────┐ ┌──────────┐ ┌──────────────┐  │
│  │  Identity  │ │ Watches  │ │Monitoring │ │ Notifs   │ │    Plans     │  │
│  │  Module    │ │ Module   │ │ Module    │ │ Module   │ │  Module      │  │
│  └─────┬──────┘ └────┬─────┘ └─────┬─────┘ └────┬─────┘ └──────┬───────┘  │
│        │             │             │            │              │           │
│        │      ┌──────▼──────┐      │      ┌─────▼─────┐        │           │
│        │      │ Providers  │      │      │  Cache/   │        │           │
│        └─────▶│  Module    │◀─────┼─────▶│  RateLimit│        │           │
│               │(Mock/HIBP) │      │      │  Module   │        │           │
│               └──────┬──────┘      │      └─────┬─────┘        │           │
│                      │             │            │              │           │
│        ┌─────────────▼─────────────▼────────────▼──────────────▼──┐       │
│        │                    SHARED KERNEL                          │       │
│        │  Config │ Database (SQLAlchemy) │ Redis │ Security │ Log │       │
│        └──────────────────────────────────────────────────────────┘       │
└─────────────────────────────────────────────────────────────────────────────┘
                                           │
                    ┌──────────────────────┼──────────────────────┐
                    ▼                      ▼                      ▼
            ┌───────────────┐      ┌───────────────┐      ┌───────────────┐
            │  PostgreSQL   │      │    Redis      │      │  Celery       │
            │  (Primary DB) │      │  (Cache/Queue)│      │  Workers +    │
            │               │      │               │      │  Beat         │
            └───────────────┘      └───────────────┘      └───────────────┘
                                           │
                                           ▼
                              ┌───────────────────────┐
                              │  External Providers   │
                              │  • HIBP API (live)    │
                              │  • Mock (fixtures)    │
                              │  • SendGrid/Mailgun   │
                              │  • SMS Provider       │
                              └───────────────────────┘
```

---

## 3. Module Details

### 3.1 Identity Module
- **Responsibility:** User registration, login, session management, password hashing (Argon2id), account deletion
- **Key Entities:** `User`, `Session`
- **API:** `POST /api/v1/auth/register`, `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `DELETE /api/v1/account`
- **Security:** Secure cookies (HttpOnly, Secure, SameSite=Lax), CSRF protection for state changes

### 3.2 Watches Module
- **Responsibility:** Watch CRUD, email verification flow, plan limit enforcement
- **Key Entities:** `WatchedEmail` (encrypted email, keyed HMAC digest, verified_at)
- **API:** `GET/POST /api/v1/watches`, `DELETE /api/v1/watches/{id}`, `POST /api/v1/watches/{id}/verify`, `GET /api/v1/watches/{id}/verification-status`
- **Verification:** Random token, hashed storage, expiry (24h), single-use, resend throttling (1/hour)

### 3.3 Providers Module
- **Responsibility:** BreachProvider interface + adapters
- **Interface:** `BreachProvider` protocol with `check_email(email: str) -> ProviderResult`
- **Mock Adapter:** Reads `fixtures/provider_responses.json`; simulates 200/404/429/503
- **HIBP Adapter:** Live HTTP calls with API key, User-Agent, timeout, retry logic
- **Normalization:** Maps provider-specific fields to internal `NormalizedBreach` model

### 3.4 Monitoring Module
- **Responsibility:** Scan orchestration — eligibility, provider call, normalization, exposure persistence
- **Flow:** 
  1. Verify watch is verified and user has scan entitlement
  2. Check Redis cache (keyed HMAC digest, 24hr TTL)
  3. If cache miss: enqueue scan task (or call provider directly for ad-hoc)
  4. On result: normalize, upsert breaches, create exposures (unique on watch_id+breach_name), enqueue notifications
- **Failure Invariant:** Failed/incomplete scans never delete existing exposures

### 3.5 Cache & Rate Limit Module
- **Cache:** Key = `sha256(hmac_key + normalized_email + provider_version)`; Value = normalized result; TTL = 24h
- **Rate Limit:** Token bucket per provider; respects `Retry-After` / `retry_after_seconds`; global concurrency limit

### 3.6 Queue & Scheduler Module
- **Queue:** Celery with Redis broker; tasks for ad-hoc scans and scheduled scans
- **Scheduler:** Celery Beat; nightly job enqueues scans for all Family-eligible watches
- **Retries:** Exponential backoff (base 60s, max 3 attempts) for 503/timeout; 429 uses provider-specified delay

### 3.7 Exposures Module
- **Responsibility:** Persist exposure associations and normalized breach metadata
- **Key Entities:** `Exposure` (watch_id, breach_name, first_seen_at), `Breach` (name, breach_date, added_date, data_classes, provider_metadata)
- **Uniqueness:** DB unique constraint on `(watch_id, breach_name)` prevents duplicates

### 3.8 Notifications Module
- **Responsibility:** Transactional outbox, deduplication, delivery
- **Outbox:** `Notification` (watch_id, breach_name, channel, idempotency_key, status, attempts, last_error)
- **Idempotency:** Unique constraint on `(watch_id, breach_name)` — one logical alert per exposure
- **Adapters:** Email (SendGrid/Mailgun + mock), SMS (pluggable + mock)
- **Delivery:** Background worker processes outbox; bounded retries; failure visible but doesn't duplicate alert

### 3.9 Recommendations Module
- **Responsibility:** Deterministic mapping from DataClasses → advice
- **Mappings (minimum):**
  - `Passwords` → "Use a password manager; change reused passwords; enable 2FA"
  - `Credit cards` → "Contact bank to freeze/replace card; monitor statements"
  - `Personal info` → "Be alert for phishing; consider credit freeze"
- **Caveats:** Jurisdiction-sensitive; no guarantees; educational only

### 3.10 Plans Module
- **Responsibility:** Free/Family entitlements, limit enforcement
- **Free:** max 1 watch, manual scans only, email notifications only
- **Family:** max 5 watches, daily scheduled scans, email + SMS notifications
- **Local Dev:** Plan switching via fixture/test helper (no Stripe required)

---

## 4. Data Flow

### 4.1 Add Watch + Verification + Ad-Hoc Scan
```
User → POST /watches (email)
     → Watches: create Watch (verified_at=null), send verification email
User → clicks link → GET /watches/{id}/verify?token=...
     → Watches: validate token, set verified_at=now
     → Monitoring: enqueue ad-hoc scan task
Worker → Monitoring: check cache → Provider.check_email()
     → Monitoring: normalize → upsert Breach → create Exposure (if new)
     → Notifications: create outbox entry (idempotent)
     → Email Worker: send notification
```

### 4.2 Nightly Scheduled Scan (Family Only)
```
Celery Beat (02:00 UTC) → Scheduler: find Family watches with verified_at
     → For each: enqueue scan task (rate-limited via queue)
Worker → Monitoring: same as ad-hoc but skips cache if forced
```

### 4.3 Notification Delivery
```
Exposure created → Notifications: INSERT outbox (ON CONFLICT DO NOTHING on idempotency_key)
Delivery Worker → SELECT pending → send via adapter → UPDATE status
On failure → increment attempts, schedule retry (exponential backoff)
```

---

## 5. Data Model (Logical)

### 5.1 Core Entities

| Entity | Key Fields | Notes |
|--------|------------|-------|
| `User` | id (PK), email_hash, password_hash, plan, created_at | Email stored as HMAC for lookup |
| `WatchedEmail` | id (PK), user_id (FK), email_encrypted, email_digest (HMAC), verified_at, created_at | Encrypted email + keyed digest for lookup |
| `VerificationToken` | id (PK), watch_id (FK), token_hash, expires_at, used_at, attempts | Single-use, 24h expiry |
| `Breach` | id (PK), name (unique), breach_date, added_date, data_classes, provider_meta | Normalized provider metadata |
| `Exposure` | id (PK), watch_id (FK), breach_id (FK), first_seen_at, scan_metadata | Unique (watch_id, breach_name) via breach_id FK |
| `Scan` | id (PK), watch_id (FK), requested_at, completed_at, status, provider, attempts, error | Audit trail |
| `Notification` | id (PK), watch_id (FK), breach_name, channel, idempotency_key, status, attempts, sent_at | Unique (watch_id, breach_name) |
| `PlanEntitlement` | user_id (PK), plan, max_watches, auto_scan, sms_enabled | Derived from subscription or local override |

### 5.2 Timestamp Semantics
| Field | Meaning | Source |
|-------|---------|--------|
| `Breach.breach_date` | Original breach occurrence date | Provider (`BreachDate`) |
| `Breach.added_date` | Date provider added to their database | Provider (`AddedDate`) |
| `Exposure.first_seen_at` | When BreachAlert first observed this watch+breach | System clock at processing time |
| `Scan.completed_at` | When scan task finished | System clock |
| `Notification.sent_at` | When notification delivered | System clock |
| *All timestamps UTC* | | |

---

## 6. Security Architecture

### 6.1 Data Protection
- **Emails at rest:** AES-256-GCM encrypted; separate encryption key (env var)
- **Lookup digest:** HMAC-SHA256 with separate key; used for cache keys, deduplication, unique indexes
- **Passwords:** Argon2id via `passlib` or `argon2-cffi`
- **Verification tokens:** Stored as bcrypt/argon2 hash; constant-time comparison
- **Secrets:** Never in logs, repo, or client bundles; env vars only

### 6.2 Access Control
- **Per-request:** Authenticated user ID from session → all service calls scoped to `user_id`
- **No IDOR:** Never trust `watch_id` from client without ownership check
- **API:** All mutating endpoints require authentication

### 6.3 Network & Transport
- **Local:** HTTP (dev), HTTPS (prod via reverse proxy)
- **Cookies:** Secure, HttpOnly, SameSite=Lax
- **CORS:** Restricted to frontend origin (configurable)
- **Headers:** CSP, HSTS, X-Frame-Options in production

### 6.4 Logging & Monitoring
- **Redaction:** Email addresses, tokens, API keys, Authorization headers stripped from logs
- **Structured:** JSON logs with correlation IDs
- **Audit:** Security-relevant events (login, verification, deletion, access denied)

---

## 7. Deployment Architecture (Target)

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│  Frontend   │     │   API       │     │  Worker     │
│  (Static)   │────▶│  (FastAPI)  │◀───▶│  (Celery)   │
│  CDN/Host   │     │  Container  │     │  Container  │
└─────────────┘     └──────┬──────┘     └──────┬──────┘
                           │                    │
                    ┌──────▼──────┐      ┌──────▼──────┐
                    │ PostgreSQL  │      │   Redis     │
                    │ (Managed)   │      │ (Managed)   │
                    └─────────────┘      └─────────────┘
```

- **Frontend:** Static build deployed to CDN (Vercel, Netlify, Cloudflare Pages, or S3+CloudFront)
- **API:** Container (Docker) on managed platform (Fly.io, Railway, Render, Cloud Run, ECS/Fargate)
- **Worker:** Same image, different entrypoint (`celery -A app.workers worker`)
- **Scheduler:** Same image, entrypoint (`celery -A app.workers beat`)
- **Database:** Managed PostgreSQL (neon, Supabase, RDS, Cloud SQL)
- **Cache/Queue:** Managed Redis (Upstash, Redis Cloud, ElastiCache)
- **Secrets:** Platform secret manager (never in image or repo)
- **TLS:** Terminated at load balancer / platform ingress

---

## 8. Technology Stack Summary

| Layer | Choice | Version Constraint |
|-------|--------|-------------------|
| Language | Python | 3.12+ |
| API Framework | FastAPI | 0.110+ |
| Validation | Pydantic | 2.7+ |
| ORM | SQLAlchemy | 2.0+ |
| Migrations | Alembic | 1.13+ |
| Database | PostgreSQL | 15+ |
| Cache/Queue | Redis | 7+ |
| Task Queue | Celery | 5.3+ |
| Scheduler | Celery Beat | 5.3+ |
| HTTP Client | httpx | 0.27+ |
| Email | SendGrid / Mailgun SDK | Latest |
| SMS | Pluggable (Twilio, Vonage, etc.) | — |
| Frontend | React + TypeScript + Vite | React 18+, TS 5+, Vite 5+ |
| Styling | Tailwind CSS | 3.4+ |
| Testing (BE) | Pytest | 8+ |
| Testing (FE) | Vitest + Playwright | Latest |
| Containers | Docker + Compose | Latest |
| CI/CD | GitHub Actions | — |

---

## 9. Open Architecture Decisions

| Decision | Status | Target Milestone |
|----------|--------|------------------|
| HIBP direct lookup vs k-anonymity | Open | M6 |
| SMS provider selection | Deferred | M8 |
| Stripe integration scope | Optional | M10 |
| Production hosting platform | Research needed | M12 |
| Backup/retention policy details | Draft in threat model | M11 |

---

*End of Architecture Document*