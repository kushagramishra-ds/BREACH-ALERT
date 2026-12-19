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
from backend.app.api.routes import router as api_router
from backend.app.api.mock_service import MockService


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """On startup: seed mock service from fixtures so routes have data (dev only)."""
    settings = get_settings()
    if settings.app_env.lower() in {"development", "dev", "local"}:
        from starter.core import load_fixture

        app.state.mock_service.seed(
            load_fixture("fixtures/watched_emails.json"),
            load_fixture("fixtures/provider_responses.json"),
        )
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)

    svc = MockService()
    # seed mock data into the service during lifespan
    app = FastAPI(
        title=settings.app_name,
        version="0.1",
        description="BreachAlert — Personal Data Breach Monitoring Service (Milestone 3 scaffolding)",
        lifespan=lifespan,
    )

    # CORS — safe defaults for local dev; production origins must be explicit
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "Accept"],
        max_age=3600,
    )

    # API routes (versioned /api/v1)
    app.include_router(api_router, prefix="/api/v1")

    # Health / readiness endpoints (no auth; always public)
    @app.get("/health", include_in_schema=False)
    async def health_check() -> JSONResponse:
        return JSONResponse({"status": "ok", "env": settings.app_env})

    @app.get("/ready", include_in_schema=False)
    def readiness_check(request: Request) -> JSONResponse:
        # Redis is checked only when configured; otherwise reported as not_configured.
        # DB is still the in-memory M3 stub here (real DB probe arrives with deployment).
        redis_state = "not_configured"
        worker_state = "unknown"
        if settings.redis_url:
            from backend.app.jobs.redis_client import get_redis, ping
            from backend.app.jobs.worker import HEARTBEAT_KEY

            client = getattr(request.app.state, "redis", None)
            if client is None:
                client = request.app.state.redis = get_redis(settings.redis_url)
            ok_redis = ping(client)
            redis_state = "ok" if ok_redis else "unavailable"
            if ok_redis:
                worker_state = "alive" if client.exists(HEARTBEAT_KEY) else "no_heartbeat"  # informational only
        ok = redis_state != "unavailable"
        return JSONResponse(
            {"status": "ready" if ok else "not_ready", "db": "ok", "redis": redis_state, "worker": worker_state},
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

    # Store the mock service on the app state for route access
    app.state.mock_service = svc

    return app
