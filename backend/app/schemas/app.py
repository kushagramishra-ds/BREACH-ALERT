"""Schemas for consent, verification and the dashboard summary."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel


class Attribution(BaseModel):
    text: str
    url: str


class ConsentResponse(BaseModel):
    hibp_email_sharing: bool
    consented_at: datetime | None = None
    provider_mode: str
    disclosure: str
    attribution: Attribution


class ConsentUpdate(BaseModel):
    hibp_email_sharing: bool
    acknowledged_disclosure: bool = False  # must be true to opt in


class ResendResponse(BaseModel):
    sent: bool
    dev_verification_token: str | None = None  # only outside production with mock email


class MonthCount(BaseModel):
    month: str  # YYYY-MM
    count: int


class ClassCount(BaseModel):
    data_class: str
    count: int


class DashboardSummary(BaseModel):
    watches: int
    verified_watches: int
    exposures: int
    pending_notifications: int
    failed_notifications: int
    last_scan_at: datetime | None
    exposures_by_month: list[MonthCount]
    data_classes: list[ClassCount]
    provider_mode: str
    simulated: bool  # any displayed exposure comes from mock data
