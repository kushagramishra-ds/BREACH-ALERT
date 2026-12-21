"""Exposure schemas. Contract: {watch_id, breach_name, first_seen_at}.

first_seen_at is when BreachAlert first observed the pair — distinct from
provider breach_date / added_date.
"""

from __future__ import annotations

from datetime import date, datetime

from pydantic import BaseModel


class ExposureResponse(BaseModel):
    id: str
    watch_id: str
    watch_email: str
    breach_name: str
    breach_date: date | None = None
    added_date: date | None = None
    data_classes: list[str] = []
    first_seen_at: datetime
    last_scan_at: datetime
    recommendations: list[str] = []
    provider: str
    provider_url: str | None = None
    simulated: bool = False  # True: fixture/mock data, not a real breach result


class ExposureListResponse(BaseModel):
    items: list[ExposureResponse]
