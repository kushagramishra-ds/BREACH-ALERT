"""FastAPI application entry point for Milestone 3 scaffolding.

Core responsibilities (all present; some delegated to Milestone 4):
- Typed settings via pydantic_settings (backend.app.core.config).
- Structured, sanitized logging (backend.app.core.logging).
- RFC 7807 problem detail errors (backend.app.core.errors).
- Health / readiness probes.
- Versioned API routes (/api/v1) with Pydantic schemas.
- CORS with safe local defaults; production is lock‑down ready.
- In‑memory mock data service wired through request.app.state for M3 demo.
- starter/core imported deliberately as the pure-domain adapter; no network logic.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.app.core.config import get_settings, Settings
from backend.app.core.errors import ApiProblem, problem_response
from backend.app.core.logging import configure_logging
from backend.app.api.billing import router as billing_router
from backend.app.api.routes import router as api_router


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Dev convenience: create tables for a local SQLite database. Production uses Alembic."""
    from backend.app.db.session import _resolve_database_url, create_all

    if _resolve_database_url().startswith("sqlite"):
        create_all()
    _log_startup_state()
    yield


def _log_startup_state() -> None:
    """One clear line per concern at boot, so a bad deployment is obvious in the logs before the first request."""
    import logging

    log = logging.getLogger("breachalert.startup")
    s = get_settings()
    if s.throttle_backend == "redis":
        if not s.redis_url:
            log.error("auth throttle needs BREACHALERT_REDIS_URL; sign-in will be refused until it is set (fail closed)")
        else:
            from backend.app.jobs.redis_client import get_redis, ping

            ok = ping(get_redis(s.redis_url, socket_timeout=1.0, connect_timeout=1.0, retries=0))
            (log.info if ok else log.error)("auth throttle Redis %s", "reachable" if ok else "UNREACHABLE: sign-in will be refused (fail closed)")
    elif s.is_production:
        log.error("production with the database throttle store: not race-free, use BREACHALERT_THROTTLE_BACKEND=redis")
    if s.email_provider == "brevo":
        from backend.app.core import email_policy

        probs = email_policy.tracking_problems(s)
        if s.is_production and probs:
            log.error("Brevo link-tracking decision not acceptable for production: %s", ", ".join(probs))
        elif s.email_tracking_decision:  # an audit line: who decided what, when, where it is recorded
            log.info("Brevo link-tracking decision: %s by %s on %s (ref %s)", s.email_tracking_decision,
                     s.email_tracking_decided_by, s.email_tracking_decided_on, s.email_tracking_reference)
    if s.is_production and s.email_provider == "mock":
        log.error("production with the mock email provider: account mail is NOT being delivered")


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)

    app = FastAPI(
        title=settings.app_name,
        version="0.1",
        description="BreachAlert — Personal Data Breach Monitoring Service (Milestone 3 scaffolding)",
        lifespan=lifespan,
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None if settings.is_production else "/redoc",
        openapi_url=None if settings.is_production else "/openapi.json",
    )
    from backend.app.core.security_headers import SecurityHeadersMiddleware
    app.add_middleware(SecurityHeadersMiddleware, hsts=settings.hsts_enabled)

    # CORS — safe defaults for local dev; production origins must be explicit
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "Accept", "X-CSRF-Token"],
        max_age=3600,
    )

    # API routes (versioned /api/v1)
    app.include_router(api_router, prefix="/api/v1")
    app.include_router(billing_router, prefix="/api/v1")

    # Health / readiness endpoints (no auth; always public)
    @app.get("/health", include_in_schema=False)
    async def health_check() -> JSONResponse:
        return JSONResponse({"status": "ok", "env": settings.app_env})

    @app.get("/ready", include_in_schema=False)
    def readiness_check(request: Request) -> JSONResponse:
        """Readiness: 503 when Redis is unreachable or the deployment is misconfigured for production.
        Everything else is reported so operators can alert on it."""
        import time

        import re

        from backend.app.core import email_policy, throttle
        from backend.app.notifications import auth_mail

        redis_state, worker_state, latency_ms = "not_configured", "unknown", None
        persistence, memory = "unknown", "unknown"
        if settings.redis_url:
            from backend.app.jobs.redis_client import get_redis, ping
            from backend.app.jobs.worker import HEARTBEAT_KEY

            client = getattr(request.app.state, "redis", None)
            if client is None:
                client = request.app.state.redis = get_redis(settings.redis_url)
            t0 = time.perf_counter()
            ok_redis = ping(client)
            redis_state = "ok" if ok_redis else "unavailable"
            if ok_redis:
                latency_ms = round((time.perf_counter() - t0) * 1000, 1)
                worker_state = "alive" if client.exists(HEARTBEAT_KEY) else "no_heartbeat"  # informational only
                try:
                    info = client.info()
                    # AOF is the only thing keeping queued jobs across a Redis restart: a failing write is an incident.
                    persistence = "error" if info.get("aof_last_write_status") == "err" or info.get("rdb_last_bgsave_status") == "err" else "ok"
                    mx = info.get("maxmemory") or 0
                    memory = "unknown" if not mx else ("high" if info.get("used_memory", 0) / mx > 0.8 else "ok")
                except Exception:  # noqa: BLE001  informational
                    pass
        problems = []
        if settings.is_production:
            if settings.throttle_backend != "redis":
                problems.append("throttle_backend_not_redis_in_production")
            if settings.email_provider == "mock":
                problems.append("email_provider_mock_in_production")
        if settings.email_provider == "brevo":
            from backend.app.core import email_policy

            if not settings.brevo_api_key:
                problems.append("brevo_api_key_missing")  # first account mail would fail with a 500
            if settings.is_production:
                if settings.email_from.lower().rsplit("@", 1)[-1].endswith((".example", ".test", ".invalid", ".localhost")):
                    problems.append("email_from_is_placeholder")
                problems += email_policy.tracking_problems(settings)
        elif settings.email_provider != "mock":
            problems.append("email_provider_unknown")
        if settings.is_production:
            from urllib.parse import urlparse

            fu = urlparse(settings.frontend_url)
            if fu.scheme != "https" or (fu.hostname or "") in ("localhost", "127.0.0.1", "::1", ""):
                problems.append("frontend_url_not_public_https")  # every emailed link is built from it
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", settings.email_from):
            problems.append("email_from_invalid")
        if settings.throttle_backend == "redis" and not settings.redis_url:
            problems.append("redis_url_missing_for_auth_throttle")  # sign-in would be refused (fail closed)
        warnings = []
        if settings.billing_provider == "stripe":
            from backend.app.billing.providers import build_provider

            try:
                build_provider(settings)
            except ValueError:
                problems.append("stripe_config_invalid")  # missing keys, or a live key (refused)
        elif settings.is_production:
            warnings.append("billing_mock_in_production")  # nobody can upgrade; fine for a free-only launch
        ok = redis_state != "unavailable" and not problems
        return JSONResponse(
            {"status": "ready" if ok else "not_ready", "db": "ok", "redis": redis_state, "worker": worker_state,
             "redis_latency_ms": latency_ms, "redis_persistence": persistence, "redis_memory": memory,
             "throttle": {"backend": settings.throttle_backend, **(throttle.health() if settings.throttle_backend == "redis" else {})},
             "email": {"provider": settings.email_provider, **auth_mail.health(),
                       **({"tracking": email_policy.decision_summary(settings)} if settings.email_provider == "brevo" else {})},
             "billing": {"provider": settings.billing_provider},
             "problems": problems, "warnings": warnings},
            status_code=200 if ok else 503,
        )

    # Global ApiProblem handler
    @app.exception_handler(ApiProblem)
    async def api_problem_handler(request: Request, exc: ApiProblem) -> JSONResponse:
        return problem_response(request, exc)

    # 422 validation detail handler
    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        errors: list[dict[str, Any]] = []
        for err in exc.errors():
            loc = " → ".join(str(p) for p in err.get("loc", []))
            errors.append({"field": loc, "code": err.get("type", "validation-error"), "message": err.get("msg", "invalid")})
        return problem_response(request, ApiProblem(422, "Validation Error", "Request body failed validation", "validation-error", errors))

    return app
