"""Watch / scan schemas. Contract: watch {id,user_id,email,verified_at}."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class WatchCreate(BaseModel):
    email: str = Field(min_length=3, max_length=320)


class WatchResponse(BaseModel):
    id: str
    email: str
    verified: bool
    verified_at: datetime | None = None
    created_at: datetime
    last_scan_at: datetime | None = None
    scan_status: Literal["never", "queued", "running", "completed", "failed"] = "never"


class WatchListResponse(BaseModel):
    items: list[WatchResponse]
    next_cursor: str | None = None


class VerifyRequest(BaseModel):
    token: str = Field(min_length=8)


class VerifyResponse(BaseModel):
    verified: bool
    verified_at: datetime
    scan_triggered: bool = False


class ScanTriggerResponse(BaseModel):
    scan_id: str
    status: Literal["queued", "running", "completed", "failed"]
    queued_at: datetime


class ScanResponse(BaseModel):
    id: str
    watch_id: str
    requested_at: datetime
    completed_at: datetime | None = None
    status: Literal["queued", "running", "completed", "failed"]
    provider: str = "mock"
    attempts: int = 0
    new_exposures: int = 0
    error: str | None = None


class ScanListResponse(BaseModel):
    items: list[ScanResponse]


def mask_email(email: str) -> str:
    """Mask local part for list views; full address only in detail responses."""
    if "@" not in email:
        return "[REDACTED_EMAIL]"
    local, _, domain = email.partition("@")
    preview = local[:2] if len(local) > 2 else local[:1]
    return f"{preview}***@{domain}"


def watch_to_response(
    watch: Any,
    *,
    created_at: datetime,
    last_scan_at: datetime | None = None,
    scan_status: Literal["never", "queued", "running", "completed", "failed"] = "never",
    mask: bool = False,
) -> WatchResponse:
    verified = bool(getattr(watch, "verified", False))
    verified_at = None
    raw_verified_at = getattr(watch, "verified_at", None)
    if isinstance(raw_verified_at, datetime):
        verified_at = raw_verified_at
    email = getattr(watch, "email", "")
    return WatchResponse(
        id=str(getattr(watch, "id", "")),
        email=mask_email(email) if mask else email,
        verified=verified or verified_at is not None,
        verified_at=verified_at,
        created_at=created_at,
        last_scan_at=last_scan_at,
        scan_status=scan_status,
    )
