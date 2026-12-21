"""Billing endpoints. Everything here is sandbox/test mode: the mock simulator, or Stripe TEST keys."""

from __future__ import annotations

import secrets
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.app.api.deps import client_ip, current_user, get_db
from backend.app.billing import service, signature
from backend.app.billing.providers import BillingProvider, build_provider
from backend.app.core.config import get_settings
from backend.app.core.errors import ApiProblem, forbidden, not_found, service_unavailable
from backend.app.db.models import CheckoutSession, User
from backend.app.services import audit

router = APIRouter(prefix="/billing", tags=["billing"])


class SubscriptionDTO(BaseModel):
    status: str
    cancel_at_period_end: bool
    current_period_end: datetime | None


class BillingResponse(BaseModel):
    provider: Literal["mock", "stripe"]
    sandbox: bool = True
    plan: Literal["free", "family"]
    subscription: SubscriptionDTO | None
    price_label: str


class CheckoutResponse(BaseModel):
    checkout_url: str


class MockPay(BaseModel):
    session_id: str
    outcome: Literal["success", "declined"]


def _provider(request: Request) -> BillingProvider:
    if getattr(request.app.state, "billing", None) is None:
        try:
            request.app.state.billing = build_provider(get_settings())
        except ValueError:
            raise service_unavailable("Billing is not configured") from None
    return request.app.state.billing


def _problem(exc: service.BillingError) -> ApiProblem:
    table = {
        "already-subscribed": (409, "You already have an active subscription."),
        "no-subscription": (409, "There is no active subscription to cancel."),
        "invalid-signature": (400, "Invalid signature."),
        "bad-payload": (400, "Invalid payload."),
        "too-large": (413, "Payload too large."),
    }
    status, detail = table[exc.code]
    return ApiProblem(status, "Conflict" if status == 409 else "Bad Request", detail, f"billing-{exc.code}")


@router.get("", response_model=BillingResponse)
def get_billing(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> BillingResponse:
    sub = service.get_subscription(db, user.id)
    return BillingResponse(
        provider=get_settings().billing_provider, plan=user.plan.value,
        subscription=SubscriptionDTO(status=sub.status, cancel_at_period_end=sub.cancel_at_period_end,
                                     current_period_end=sub.current_period_end) if sub else None,
        price_label="Family plan (sandbox pricing: no real charge)")


@router.post("/checkout", response_model=CheckoutResponse)
def checkout(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> CheckoutResponse:
    try:
        co = service.start_checkout(db, _provider(request), user, get_settings().frontend_url)
    except service.BillingError as exc:
        raise _problem(exc) from None
    except RuntimeError:
        raise service_unavailable("The payment provider is unavailable. Try again later.") from None
    audit.record(db, "checkout_started", "success", ip=client_ip(request), user_id=user.id)
    return CheckoutResponse(checkout_url=co.url)


@router.post("/cancel", status_code=204)
def cancel(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> Response:
    provider = _provider(request)
    try:
        sub = service.request_cancel(db, provider, user)
    except service.BillingError as exc:
        raise _problem(exc) from None
    except RuntimeError:
        raise service_unavailable("The payment provider is unavailable. Try again later.") from None
    if provider.name == "mock":  # the simulator ends the plan the same way a real provider would: a signed event
        _deliver_mock(db, provider, "customer.subscription.deleted", {"id": sub.provider_subscription_id, "status": "canceled"})
    return Response(status_code=204)


@router.post("/webhook")
async def webhook(request: Request, db: Session = Depends(get_db)) -> dict:
    """Called by the payment provider, not a browser: no cookie, no CSRF; authenticity is the signature over the raw body."""
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > service.MAX_BODY:
        raise _problem(service.BillingError("too-large"))
    raw = b""
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > service.MAX_BODY:
            raise _problem(service.BillingError("too-large"))
    try:
        service.handle_webhook(db, _provider(request), raw, request.headers.get("stripe-signature"),
                               get_settings().billing_webhook_tolerance_seconds)
    except service.BillingError as exc:
        audit.record(db, "billing_webhook_rejected", "failure", ip=client_ip(request), detail=exc.code)
        raise _problem(exc) from None
    return {"received": True}


# ------------------------------------------------------------------ sandbox simulator (never in production)
def _deliver_mock(db: Session, provider: BillingProvider, etype: str, obj: dict) -> None:
    raw = service.mock_event(etype, obj)
    service.handle_webhook(db, provider, raw, signature.sign(raw, provider.webhook_secret()),
                           get_settings().billing_webhook_tolerance_seconds)


@router.post("/mock/pay", status_code=204)
def mock_pay(payload: MockPay, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> Response:
    """Stands in for the provider's hosted page. It does what the real provider does: sends a SIGNED event to the webhook path."""
    s = get_settings()
    if s.is_production or s.billing_provider != "mock":
        raise not_found()
    co = db.get(CheckoutSession, payload.session_id)
    if co is None or co.user_id != user.id or co.status != "pending":
        raise not_found("Checkout session not found")
    provider = _provider(request)
    if payload.outcome == "success":
        _deliver_mock(db, provider, "checkout.session.completed",
                      {"id": co.id, "client_reference_id": user.id, "payment_status": "paid",
                       "subscription": f"sub_mock_{secrets.token_hex(10)}"})
    else:
        _deliver_mock(db, provider, "checkout.session.async_payment_failed", {"id": co.id})
    return Response(status_code=204)
