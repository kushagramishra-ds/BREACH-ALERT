# BreachAlert Backend

FastAPI-based modular monolith backend (Milestone 3 scaffolding). Persistence, auth, queue, scheduler, and notifications land in Milestones 4–8.

## Structure
```
backend/
  app/
    main.py            # FastAPI application factory + lifespan
    core/
      config.py        # Typed pydantic-settings (env only, no secrets)
      logging.py       # Structured JSON logging with PII redaction
      errors.py        # RFC 7807 problem detail helpers
    api/
      routes.py        # Versioned /api/v1 routes (auth, watches, scans, exposures, notifications, plan)
      mock_service.py  # In-memory M3 demo service (seeded from fixtures via starter/core)
    schemas/
      auth.py
      watches.py
      scans.py
      exposures.py
      notifications.py
      plan.py
  tests/
    test_main.py       # Backend smoke tests
```

## Run locally
```bash
# From project root
py -m pip install -r requirements.txt
py -m uvicorn backend.app.main:create_app --factory --reload --no-proxy-headers
```
Or use the TestClient-based smoke tests.

## Environment
Copy `.env.example` to `.env` and adjust. Never commit real secrets.

## Milestone status
- M3 complete: app factory, settings, logging, health/readiness, versioned routes, Pydantic schemas, RFC 7807 errors, CORS.
- M4 next: SQLAlchemy models, Alembic migrations, auth/password hashing, verification tokens, authorization, deletion cascade.
