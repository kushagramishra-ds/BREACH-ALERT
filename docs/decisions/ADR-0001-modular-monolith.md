# ADR-0001: Modular Monolith Architecture

**Status:** Accepted  
**Date:** 2026-12-15  
**Deciders:** Technical Lead, Product Owner  
**Tags:** architecture, backend, structure

---

## Context

BreachAlert is a personal data breach monitoring service with the following characteristics:
- Multiple bounded domains: identity, watch management, breach monitoring, notifications, plans
- Requirement for async processing (queue workers, scheduled scans)
- Need for clear separation of concerns for security, testing, and future extensibility
- Single deployment target for MVP (local demo, then containerized deployment)
- Team size: 1-2 engineers during development

The project brief allows Python or Node.js; we selected **Python + FastAPI** based on the supplied starter scaffold.

---

## Decision

We will implement BreachAlert as a **modular monolith** — a single deployable backend service with strict internal module boundaries that mirror service boundaries. Each module owns its data, logic, and interface. Modules communicate via well-defined internal interfaces (Python protocols/interfaces), not direct database access or shared models.

### Module Boundaries

| Module | Responsibility | Key Interfaces |
|--------|----------------|----------------|
| `identity` | User registration, authentication, sessions, password hashing | `UserService`, `AuthService` |
| `watches` | Watch CRUD, verification flow, plan entitlements | `WatchService`, `VerificationService`, `EntitlementService` |
| `providers` | BreachProvider interface, mock adapter, HIBP adapter | `BreachProvider` (protocol) |
| `monitoring` | Scan orchestration, eligibility, normalization, exposure persistence | `MonitoringService` |
| `cache` | Redis cache (24hr TTL, keyed digest), rate limiting | `CacheService`, `RateLimitService` |
| `queue` | Celery tasks for ad-hoc/scheduled scans, retry policies | `ScanTask`, `Scheduler` |
| `exposures` | Exposure persistence, uniqueness, first_seen_at | `ExposureRepository` |
| `notifications` | Outbox, deduplication, email/SMS adapters | `NotificationService`, `EmailAdapter`, `SMSAdapter` |
| `recommendations` | Deterministic advice mapping from DataClasses | `RecommendationService` |
| `plans` | Free/Family entitlements, limit enforcement | `PlanService` |

### Enforcement Rules

1. **No cross-module model imports** — Modules expose only interfaces (Protocols/ABCs) and DTOs (Pydantic models) in their public `__init__.py` or `schemas/` submodule.
2. **Database access only via module's own repository** — No `SELECT` from another module's tables.
3. **Shared kernel only for:** domain events (if used), common value objects (Email, UserId), and infrastructure (database session, Redis client).
4. **API routes import service interfaces, not implementations** — Dependency injection via FastAPI `Depends`.

---

## Consequences

### Positive
- Clear ownership and testability per module
- Can extract a module to a separate service later if needed (e.g., notifications)
- Single deployment simplifies local dev, CI, and initial production deploy
- Matches the "modular monolith" recommendation in IMPLEMENTATION_PLAN.md Section 5

### Negative
- Requires discipline to maintain boundaries (enforced by code review, not tooling)
- All modules share process memory and database connection pool
- Schema changes require coordinated migrations

### Risks & Mitigations
| Risk | Mitigation |
|------|------------|
| Module boundaries erode over time | Architectural decision records for cross-module changes; lint rule to forbid cross-module model imports |
| Shared database becomes bottleneck | Use connection pooling; monitor query performance; plan for read replicas if needed |
| Celery workers need access to all modules | Workers import only the `monitoring` and `providers` modules they need; share kernel only |

---

## Alternatives Considered

| Alternative | Rejected Because |
|-------------|------------------|
| **Microservices** (separate deployables for identity, watches, monitoring, notifications) | Overhead for MVP: multiple deployments, service discovery, distributed tracing, network latency, operational complexity. Team is too small. |
| **Layered monolith** (controllers → services → repositories, all in one package) | Tends toward "spaghetti" with cross-layer imports; harder to extract later; weaker encapsulation of domain logic. |
| **Single-package FastAPI with no internal boundaries** | No separation of concerns; security/auth logic mixed with monitoring; hard to test in isolation; violates IMPLEMENTATION_PLAN.md Section 5. |

---

## Implementation Notes

- Directory structure: `backend/app/{identity,watches,providers,monitoring,cache,queue,exposures,notifications,recommendations,plans}/`
- Each module has: `schemas.py` (public DTOs), `interfaces.py` (Protocols), `service.py` (implementation), `repository.py` (if DB), `router.py` (API routes — optional, can be in `api/` root)
- Shared kernel: `backend/app/core/` (config, security, database, common value objects)
- API routes live in `backend/app/api/` and inject module services via `Depends`

---

## Related Decisions

- ADR-0002: Provider Abstraction Interface (planned, Milestone 5)
- ADR-0003: Email Encryption and Keyed HMAC Strategy (planned, Milestone 4)
- ADR-0004: Scheduled Scan Eligibility — Family Only (resolves OQ-01)

---

*End of ADR-0001*