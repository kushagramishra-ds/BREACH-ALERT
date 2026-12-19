"""Plan entitlement schemas (server-side enforcement; no Stripe in M3)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class PlanEntitlements(BaseModel):
    max_watches: int
    auto_scan: bool
    sms_enabled: bool


class AccountResponse(BaseModel):
    id: str
    email: str
    plan: Literal["free", "family"]
    plan_entitlements: PlanEntitlements
    watch_count: int
    created_at: datetime


class PlanResponse(BaseModel):
    plan: Literal["free", "family"]
    plan_entitlements: PlanEntitlements


class PlanSwitchRequest(BaseModel):
    plan: Literal["free", "family"]


def entitlements_for(plan: str) -> PlanEntitlements:
    if plan == "family":
        return PlanEntitlements(max_watches=5, auto_scan=True, sms_enabled=True)
    return PlanEntitlements(max_watches=1, auto_scan=False, sms_enabled=False)
