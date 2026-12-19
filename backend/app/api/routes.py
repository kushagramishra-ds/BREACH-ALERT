"""API router aggregation and versioned handlers for Milestone 3 scaffolding.

All routes are /api/v1-scoped. This is a scaffold: auth is replaced by a
fixed local-dev user; persistence is in-memory via MockService.

Implemented handlers:
- GET /health, /ready (public)
- GET /api/v1/health (compatibility)
- GET /api/v1/account, /api/v1/auth/me, /api/v1/plan, POST /api/v1/plan/switch (local-dev only)
- GET /api/v1/watches, POST /api/v1/watches, DELETE /api/v1/watches/{watch_id}
- POST /api/v1/watches/{watch_id}/scan, GET /api/v1/watches/{watch_id}/scans, GET /api/v1/scans/{scan_id}
- GET /api/v1/exposures, GET /api/v1/watches/{watch_id}/exposures, GET /api/v1/exposures/{exposure_id}
- GET /api/v1/notifications, GET /api/v1/notifications/{notification_id}
- POST /api/v1/watches/{watch_id}/verify, GET /api/v1/watches/{watch_id}/verification-status

Unimplemented in M3 (return 501 or stubbed logic): real auth/login, email
verification tokens, HIBP live, Redis queue, Celery worker, Stripe. Those
arrive in M4-M10. This scaffold makes the HTTP contract exercisable now.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, Path, Query, Request
from fastapi.responses import JSONResponse

# Correct imports (absolute; tests ensure sys.path covers root)
from backend.app.core.config import get_settings, Settings
from backend.app.core.errors import ApiProblem, forbidden, not_found, service_unavailable
from backend.app.schemas.auth import RegisterResponse, UserResponse
from backend.app.schemas.exposures import ExposureListResponse, ExposureResponse
from backend.app.schemas.notifications import NotificationListResponse, NotificationResponse
from backend.app.services.recommendations import recommend_text
from backend.app.schemas.plan import PlanResponse, entitlements_for
from backend.app.schemas.watches import (
    ScanListResponse,
    ScanResponse,
    WatchCreate,
    WatchListResponse,
    WatchResponse,
    mask_email,
    watch_to_response,
)
from starter.core import process_scan, Exposure

router = APIRouter()

# Fixed dev user (M3 only — no real auth). Real auth lands in Milestone 4.
DEV_USER_ID = "u_dev"
DEV_EMAIL = "dev@example.test"


def _mock_service(request):
    service = getattr(request.app.state, "mock_service", None)
    if service is None:
        raise service_unavailable("Mock service not initialized")
    return service


# ---------------------------------------------------------------- health
@router.get("/health", include_in_schema=True, tags=["health"])
async def api_health() -> JSONResponse:
    settings = get_settings()
    return JSONResponse({"status": "ok", "env": settings.app_env})


# ---------------------------------------------------------------- account/plan/me
@router.get("/account", tags=["account"])
async def get_account(request: Request) -> JSONResponse:
    svc = _mock_service(request)
    plan = svc.plan
    ent = entitlements_for(plan)
    payload = {
        "id": DEV_USER_ID,
        "email": DEV_EMAIL,
        "plan": plan,
        "plan_entitlements": {"max_watches": ent.max_watches, "auto_scan": ent.auto_scan, "sms_enabled": ent.sms_enabled},
        "watch_count": len(svc.watches),
        "created_at": svc.created_at.isoformat(),
    }
    return JSONResponse(payload)


@router.get("/auth/me", tags=["auth"])
async def get_me(request: Request) -> JSONResponse:
    svc = _mock_service(request)
    return JSONResponse(
        {"id": DEV_USER_ID, "email": DEV_EMAIL, "plan": svc.plan, "created_at": svc.created_at.isoformat()}
    )


@router.get("/plan", response_model=PlanResponse, tags=["plan"])
async def get_plan(request: Request) -> PlanResponse:
    svc = _mock_service(request)
    return PlanResponse(plan=svc.plan, plan_entitlements=entitlements_for(svc.plan))  # type: ignore[arg-type]


@router.post("/plan/switch", tags=["plan"])
async def switch_plan(payload: dict[str, Any], request: Request) -> JSONResponse:
    """Local-dev only: never enable in production."""
    settings = get_settings()
    if settings.is_production:
        return JSONResponse(
            {"detail": "Plan switching disabled in production", "error_type": "plan-switch-disabled"},
            status_code=403,
        )
    svc = _mock_service(request)
    plan = payload.get("plan")
    if plan not in ("free", "family"):
        raise ApiProblem(422, "Validation Error", "plan must be 'free' or 'family'", "validation-error")
    svc.plan = plan
    return JSONResponse({"plan": plan, "plan_entitlements": entitlements_for(plan).model_dump()})


# ---------------------------------------------------------------- auth (stub)
@router.post("/auth/register", tags=["auth"])
async def register_stub() -> JSONResponse:
    return JSONResponse(
        {"detail": "Auth is not implemented in Milestone 3; see Milestone 4.", "error_type": "not-implemented"},
        status_code=501,
    )


@router.post("/auth/login", tags=["auth"])
async def login_stub() -> JSONResponse:
    return JSONResponse(
        {"detail": "Auth is not implemented in Milestone 3; see Milestone 4.", "error_type": "not-implemented"},
        status_code=501,
    )


@router.post("/auth/logout", tags=["auth"])
async def logout_stub() -> JSONResponse:
    return JSONResponse(
        {"detail": "Auth is not implemented in Milestone 3; see Milestone 4.", "error_type": "not-implemented"},
        status_code=501,
    )


# ---------------------------------------------------------------- watches
@router.get("/watches", response_model=WatchListResponse, tags=["watches"])
async def list_watches(request: Request) -> WatchListResponse:
    svc = _mock_service(request)
    items = []
    for watch in svc.watches:
        created_at = svc.watch_created_at.get(watch.id, svc.created_at)
        items.append(watch_to_response(watch, created_at=created_at, mask=True))
    return WatchListResponse(items=items)


@router.post("/watches", status_code=201, tags=["watches"])
async def create_watch(payload: WatchCreate, request: Request) -> JSONResponse:
    svc = _mock_service(request)
    email = payload.email.strip()
    if "@" not in email:
        raise ApiProblem(422, "Validation Error", "Invalid email format", "validation-error")
    for existing in svc.watches:
        if existing.email.lower() == email.lower():
            return JSONResponse(
                {"detail": "Watch already exists", "error_type": "conflict"},
                status_code=409,
            )
    ent = entitlements_for(svc.plan)
    if len(svc.watches) >= ent.max_watches:
        return JSONResponse(
            {"detail": f"Plan limit exceeded: max {ent.max_watches} watch(es)", "error_type": "plan-limit-exceeded"},
            status_code=403,
        )
    watch_id = f"wat_{uuid4().hex[:12]}"
    now = datetime.now(UTC)
    svc.watch_created_at[watch_id] = now
    # verified=False until real verification in M4
    from backend.app.api.mock_service import MockService  # local to avoid heavy import churn
    from starter.core import Watch

    watch = Watch(id=watch_id, user_id=DEV_USER_ID, email=email, verified_at=None, verified=False)
    svc.watches.append(watch)
    response = watch_to_response(watch, created_at=now, mask=False)
    return JSONResponse(response.model_dump(mode="json"), status_code=201)


@router.get("/watches/{watch_id}", response_model=WatchResponse, tags=["watches"])
async def get_watch(watch_id: str = Path(...), request: Request = None) -> WatchResponse:  # type: ignore[assignment]
    svc = _mock_service(request)
    for watch in svc.watches:
        if watch.id == watch_id:
            created_at = svc.watch_created_at.get(watch.id, svc.created_at)
            # ownership: mock seeds belong to DEV_USER_ID; cross-user denial is enforced in M4.
            return watch_to_response(watch, created_at=created_at, mask=False)
    raise not_found("Watch not found")


@router.delete("/watches/{watch_id}", tags=["watches"])
async def delete_watch(watch_id: str = Path(...), request: Request = None) -> JSONResponse:  # type: ignore[assignment]
    svc = _mock_service(request)
    for idx, watch in enumerate(svc.watches):
        if watch.id == watch_id:
            # Deletion clears watch + related in-memory exposures/scans (cache/notifications land in M4/M7/M8).
            del svc.watches[idx]
            svc.watch_created_at.pop(watch_id, None)
            svc.scans = [s for s in svc.scans if s.get("watch_id") != watch_id]
            svc.exposures = [e for e in svc.exposures if e.get("watch_id") != watch_id]
            return JSONResponse({"deleted": True})
    raise not_found("Watch not found")


@router.get("/watches/{watch_id}/verification-status", tags=["watches"])
async def verification_status(watch_id: str = Path(...), request: Request = None) -> JSONResponse:  # type: ignore[assignment]
    svc = _mock_service(request)
    for watch in svc.watches:
        if watch.id == watch_id:
            return JSONResponse({"verified": bool(watch.verified), "verified_at": watch.verified_at})
    raise not_found("Watch not found")


@router.post("/watches/{watch_id}/verify", tags=["watches"])
async def verify_watch_stub(watch_id: str = Path(...), request: Request = None) -> JSONResponse:  # type: ignore[assignment]
    return JSONResponse(
        {"detail": "Email verification tokens are not implemented in Milestone 3; see Milestone 4.", "error_type": "not-implemented"},
        status_code=501,
    )


@router.post("/watches/{watch_id}/resend-verification", tags=["watches"])
async def resend_verification_stub(watch_id: str = Path(...), request: Request = None) -> JSONResponse:  # type: ignore[assignment]
    return JSONResponse(
        {"detail": "Email verification tokens are not implemented in Milestone 3; see Milestone 4.", "error_type": "not-implemented"},
        status_code=501,
    )


# ---------------------------------------------------------------- scans
@router.post("/watches/{watch_id}/scan", status_code=202, tags=["scans"])
async def trigger_scan(watch_id: str = Path(...), request: Request = None) -> JSONResponse:  # type: ignore[assignment]
    svc = _mock_service(request)
    watch = next((w for w in svc.watches if w.id == watch_id), None)
    if watch is None:
        raise not_found("Watch not found")

    provider_result = next((r for r in svc.provider_responses if r.category != "rate_limited"), None)
    if provider_result is None:
        provider_result = svc.provider_responses[0] if svc.provider_responses else None
    if provider_result is None:
        raise service_unavailable("No provider responses seeded")

    result = process_scan(
        watch=watch,
        provider_result=provider_result,
        known_exposures=[
            Exposure(watch_id=e["watch_id"], breach_name=e["breach_name"], first_seen_at=e["first_seen_at"])
            for e in svc.exposures
            if e["watch_id"] == watch_id
        ],
    )

    scan_id = f"scn_{uuid4().hex[:12]}"
    queued_at = datetime.now(UTC)
    status_map = {
        "scanned": "completed",
        "no_match": "completed",
        "rate_limited": "failed",
        "service_unavailable": "failed",
        "error": "failed",
        "skipped_unverified": "failed",
    }
    scan_status = status_map.get(result.status, "failed")

    new_count = len(result.new_exposures)
    scan_record = {
        "id": scan_id,
        "watch_id": watch_id,
        "requested_at": queued_at.isoformat(),
        "completed_at": result.processing_time,
        "status": scan_status,
        "provider": "mock",
        "attempts": 1,
        "new_exposures": new_count,
        "error": None if scan_status == "completed" else f"scan status: {result.status}",
        "detail_status": result.status,
        "retry_after_seconds": result.retry_after_seconds,
    }
    svc.scans.append(scan_record)

    breach_by_name = {b.name: b for b in result.breaches}
    for exp in result.new_exposures:
        classes = list(breach_by_name[exp.breach_name].data_classes) if exp.breach_name in breach_by_name else []
        svc.exposures.append(
            {
                "id": f"exp_{uuid4().hex[:12]}",
                "watch_id": exp.watch_id,
                "watch_email": watch.email,
                "breach_name": exp.breach_name,
                "breach_date": None,
                "added_date": None,
                "data_classes": classes,
                "first_seen_at": exp.first_seen_at,
                "last_scan_at": result.processing_time or queued_at.isoformat(),
                "recommendations": recommend_text(classes),
                "provider": "mock",
                "provider_url": None,
            }
        )

    if result.status == "skipped_unverified":
        return JSONResponse(
            {
                "detail": "Watch is not verified; scan not accepted",
                "error_type": "verification-required",
                "scan_status": scan_status,
            },
            status_code=409,
        )
    if result.status == "rate_limited":
        return JSONResponse(
            {
                "detail": "Rate limited by provider; honor retry delay",
                "error_type": "rate-limited",
                "retry_after_seconds": result.retry_after_seconds,
                "scan_status": scan_status,
            },
            status_code=429,
            headers={"Retry-After": str(result.retry_after_seconds or 60)},
        )
    if result.status in {"service_unavailable", "error"}:
        return JSONResponse(
            {"detail": f"Provider error: {result.status}", "error_type": "service-unavailable", "scan_status": scan_status},
            status_code=503,
        )

    return JSONResponse(
        {"scan_id": scan_id, "status": scan_status, "queued_at": queued_at.isoformat(), "new_exposures": new_count}
    )


@router.get("/watches/{watch_id}/scans", response_model=ScanListResponse, tags=["scans"])
async def list_scans(watch_id: str = Path(...), request: Request = None) -> ScanListResponse:  # type: ignore[assignment]
    svc = _mock_service(request)
    items = [ScanResponse(**svc_to_scan(s)) for s in svc.scans if s["watch_id"] == watch_id]
    return ScanListResponse(items=items)


def svc_to_scan(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": record["id"],
        "watch_id": record["watch_id"],
        "requested_at": record["requested_at"],
        "completed_at": record.get("completed_at"),
        "status": record["status"],
        "provider": record.get("provider", "mock"),
        "attempts": record.get("attempts", 0),
        "new_exposures": record.get("new_exposures", 0),
        "error": record.get("error"),
    }


@router.get("/scans/{scan_id}", response_model=ScanResponse, tags=["scans"])
async def get_scan(scan_id: str = Path(...), request: Request = None) -> ScanResponse:  # type: ignore[assignment]
    svc = _mock_service(request)
    rec = next((s for s in svc.scans if s["id"] == scan_id), None)
    if rec is None:
        raise not_found("Scan not found")
    return ScanResponse(**svc_to_scan(rec))


# ---------------------------------------------------------------- exposures
@router.get("/exposures", response_model=ExposureListResponse, tags=["exposures"])
async def list_exposures(request: Request) -> ExposureListResponse:
    svc = _mock_service(request)
    return ExposureListResponse(items=[ExposureResponse(**e) for e in svc.exposures])


@router.get("/watches/{watch_id}/exposures", response_model=ExposureListResponse, tags=["exposures"])
async def list_watch_exposures(watch_id: str = Path(...), request: Request = None) -> ExposureListResponse:  # type: ignore[assignment]
    svc = _mock_service(request)
    if not any(w.id == watch_id for w in svc.watches):
        raise not_found("Watch not found")
    items = [ExposureResponse(**e) for e in svc.exposures if e["watch_id"] == watch_id]
    return ExposureListResponse(items=items)


@router.get("/exposures/{exposure_id}", response_model=ExposureResponse, tags=["exposures"])
async def get_exposure(exposure_id: str = Path(...), request: Request = None) -> ExposureResponse:  # type: ignore[assignment]
    svc = _mock_service(request)
    rec = next((e for e in svc.exposures if e["id"] == exposure_id), None)
    if rec is None:
        raise not_found("Exposure not found")
    return ExposureResponse(**rec)


# ---------------------------------------------------------------- notifications
@router.get("/notifications", response_model=NotificationListResponse, tags=["notifications"])
async def list_notifications(request: Request) -> NotificationListResponse:
    svc = _mock_service(request)
    # Outbox notifications are created by the worker in Milestone 8.
    items: list[NotificationResponse] = []
    for notif in getattr(svc, "notifications", []):
        items.append(NotificationResponse(**notif))
    return NotificationListResponse(items=items)


@router.get("/notifications/{notification_id}", response_model=NotificationResponse, tags=["notifications"])
async def get_notification(notification_id: str = Path(...), request: Request = None) -> NotificationResponse:  # type: ignore[assignment]
    svc = _mock_service(request)
    for notif in getattr(svc, "notifications", []):
        if notif["id"] == notification_id:
            return NotificationResponse(**notif)
    raise not_found("Notification not found")


# ---------------------------------------------------------------- account deletion (stub)
@router.delete("/account", tags=["account"])
async def delete_account_stub() -> JSONResponse:
    return JSONResponse(
        {"detail": "Account deletion is not implemented in Milestone 3; see Milestone 4.", "error_type": "not-implemented"},
        status_code=501,
    )
