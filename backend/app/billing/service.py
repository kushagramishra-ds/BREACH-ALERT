"""Billing rules. The ONLY place a plan changes from a payment is `apply_event`, and it only sees events whose
signature was verified over the exact raw body (handle_webhook). Redirects from the checkout page never grant a plan."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.billing import signature
from backend.app.billing.providers import BillingProvider
from backend.app.db.models import BillingEvent, CheckoutSession, Plan, Subscription, User
from backend.app.services import audit

log = logging.getLogger("breachalert.billing")
MAX_BODY = 64 * 1024
CHECKOUT_TTL = timedelta(minutes=30)


class BillingError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code  # already-subscribed | no-subscription | invalid-signature | bad-payload | too-large


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(d: datetime | None) -> datetime | None:
    return d.replace(tzinfo=timezone.utc) if d is not None and d.tzinfo is None else d


def get_subscription(db: Session, user_id: str) -> Subscription | None:
    return db.get(Subscription, user_id)


def has_active_subscription(sub: Subscription | None) -> bool:
    return bool(sub and sub.status in ("active", "past_due"))


# ------------------------------------------------------------------ user-initiated
def start_checkout(db: Session, provider: BillingProvider, user: User, frontend_url: str) -> CheckoutSession:
    """One live checkout per user, and none for someone who already pays: this is what prevents a double charge."""
    if has_active_subscription(get_subscription(db, user.id)):
        raise BillingError("already-subscribed")
    now = _now()
    existing = db.scalar(select(CheckoutSession).where(
        CheckoutSession.user_id == user.id, CheckoutSession.status == "pending", CheckoutSession.provider == provider.name))
    if existing and _aware(existing.expires_at) > now:
        return existing
    base = frontend_url.rstrip("/")
    co = provider.create_checkout(user.id, f"{base}/billing?checkout=success", f"{base}/billing?checkout=cancelled")
    if existing:
        existing.status = "failed"  # expired: superseded
    row = CheckoutSession(id=co.session_id, user_id=user.id, provider=provider.name, url=co.url, status="pending",
                          created_at=now, expires_at=now + CHECKOUT_TTL)
    db.add(row)
    db.commit()
    return row


def request_cancel(db: Session, provider: BillingProvider, user: User) -> Subscription:
    sub = get_subscription(db, user.id)
    if not has_active_subscription(sub):
        raise BillingError("no-subscription")
    if sub.provider_subscription_id:
        provider.cancel_at_period_end(sub.provider_subscription_id)  # the plan ends via the provider's deleted event
    sub.cancel_at_period_end = True
    db.commit()
    return sub


# ------------------------------------------------------------------ webhook
def handle_webhook(db: Session, provider: BillingProvider, raw: bytes, header: str | None, tolerance: int) -> str:
    """Verify, then apply. Returns the outcome string. Raises BillingError for anything unverifiable."""
    if len(raw) > MAX_BODY:
        raise BillingError("too-large")
    if not signature.verify(raw, header, provider.webhook_secret(), tolerance):
        raise BillingError("invalid-signature")
    try:
        event = json.loads(raw)
        eid, etype, created = str(event["id"])[:128], str(event["type"])[:64], int(event.get("created", 0))
        obj = event["data"]["object"]
        assert isinstance(obj, dict)
    except (ValueError, KeyError, TypeError, AssertionError):
        raise BillingError("bad-payload") from None
    return apply_event(db, provider.name, eid, etype, created, obj)


def apply_event(db: Session, provider: str, eid: str, etype: str, created: int, obj: dict[str, Any]) -> str:
    if db.get(BillingEvent, eid):
        return "duplicate"
    try:
        outcome = _dispatch(db, provider, etype, created, obj)
        db.add(BillingEvent(id=eid, provider=provider, type=etype, outcome=outcome, received_at=_now()))
        db.commit()  # state change and the event id commit together: a retry after a crash is applied exactly once
    except IntegrityError:  # the same event id arrived concurrently
        db.rollback()
        return "duplicate"
    except Exception:
        db.rollback()
        raise
    return outcome


def _dispatch(db: Session, provider: str, etype: str, created: int, obj: dict[str, Any]) -> str:
    if etype == "checkout.session.completed":
        return _checkout_completed(db, provider, created, obj)
    if etype in ("checkout.session.async_payment_failed", "checkout.session.expired"):
        co = db.get(CheckoutSession, str(obj.get("id", "")))
        if co and co.status == "pending":
            co.status = "failed"
            return "checkout_failed"
        return "ignored"
    if etype in ("customer.subscription.updated", "customer.subscription.deleted"):
        return _subscription_changed(db, etype, created, obj)
    return "ignored"


def _set_plan(db: Session, user_id: str, plan: Plan) -> bool:
    user = db.get(User, user_id)
    if user is None:
        return False
    user.plan = plan
    return True


def _checkout_completed(db: Session, provider: str, created: int, obj: dict[str, Any]) -> str:
    co = db.get(CheckoutSession, str(obj.get("id", "")))
    # Only a checkout we issued, to this very user, still waiting: a forged/replayed/foreign session id changes nothing.
    if co is None or co.provider != provider or co.user_id != obj.get("client_reference_id") or co.status != "pending":
        return "rejected_unknown_session"
    if obj.get("payment_status") != "paid":
        co.status = "failed"
        return "checkout_unpaid"
    sub_id = str(obj.get("subscription") or "")[:128] or None
    sub = get_subscription(db, co.user_id)
    co.status = "completed"
    if has_active_subscription(sub) and sub.provider_subscription_id != sub_id:
        # A second, different subscription paid for the same user (e.g. two tabs). Keep ONE; flag the extra for a refund.
        log.error("duplicate subscription payment for one account: refund the extra charge manually")
        audit.record(db, "billing_duplicate_payment", "failure", user_id=co.user_id)
        return "duplicate_subscription"
    if sub is None:
        sub = Subscription(user_id=co.user_id, provider=provider, status="active", provider_subscription_id=sub_id,
                           cancel_at_period_end=False, last_event_at=created, updated_at=_now())
        db.add(sub)
    else:
        sub.status, sub.provider, sub.provider_subscription_id = "active", provider, sub_id
        sub.cancel_at_period_end, sub.last_event_at = False, max(sub.last_event_at, created)
    _set_plan(db, co.user_id, Plan.FAMILY)
    return "plan_upgraded"


def _subscription_changed(db: Session, etype: str, created: int, obj: dict[str, Any]) -> str:
    sid = str(obj.get("id", ""))
    sub = db.scalar(select(Subscription).where(Subscription.provider_subscription_id == sid)) if sid else None
    if sub is None:
        return "ignored_unknown_subscription"
    if created < sub.last_event_at:
        return "ignored_out_of_order"  # an older event delivered after a newer one must not undo it
    sub.last_event_at = created
    if etype == "customer.subscription.deleted" or obj.get("status") in ("canceled", "incomplete_expired"):
        sub.status, sub.cancel_at_period_end = "canceled", False
        _set_plan(db, sub.user_id, Plan.FREE)
        return "plan_downgraded"
    sub.status = "past_due" if obj.get("status") in ("past_due", "unpaid") else "active"
    sub.cancel_at_period_end = bool(obj.get("cancel_at_period_end", sub.cancel_at_period_end))
    end = obj.get("current_period_end")
    if isinstance(end, int):
        sub.current_period_end = datetime.fromtimestamp(end, timezone.utc)
    if sub.status == "active":
        _set_plan(db, sub.user_id, Plan.FAMILY)
    return "subscription_updated"


# ------------------------------------------------------------------ mock sandbox
def mock_event(etype: str, obj: dict[str, Any]) -> bytes:
    import secrets, time
    return json.dumps({"id": f"evt_mock_{secrets.token_hex(12)}", "type": etype, "created": int(time.time()),
                       "data": {"object": obj}}, separators=(",", ":")).encode()
