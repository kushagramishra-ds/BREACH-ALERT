"""Billing providers. `mock` is a local sandbox simulator (no money, no network). `stripe` talks to Stripe TEST mode over
plain httpx (no SDK); live keys are refused at construction. Plan changes never come from these calls: only from
signature-verified webhook events (service.py)."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Optional, Protocol

import httpx

from backend.app.core.security import keyed_digest


@dataclass
class Checkout:
    session_id: str
    url: str


class BillingProvider(Protocol):
    name: str

    def create_checkout(self, user_id: str, success_url: str, cancel_url: str) -> Checkout: ...
    def cancel_at_period_end(self, subscription_id: str) -> None: ...
    def webhook_secret(self) -> str: ...


class MockBilling:
    name = "mock"

    def __init__(self, frontend_url: str) -> None:
        self._front = frontend_url.rstrip("/")

    def create_checkout(self, user_id: str, success_url: str, cancel_url: str) -> Checkout:
        sid = f"cs_mock_{secrets.token_hex(16)}"
        return Checkout(sid, f"{self._front}/billing/mock-checkout?session={sid}")

    def cancel_at_period_end(self, subscription_id: str) -> None:  # the service emits a signed deletion event instead
        return None

    def webhook_secret(self) -> str:
        return keyed_digest("billing-mock-webhook", "v1")  # derived from the server key: never a shared constant


class StripeBilling:
    name = "stripe"
    _API = "https://api.stripe.com/v1"

    def __init__(self, secret_key: str, webhook_secret: str, price_id: str, client: Optional[httpx.Client] = None) -> None:
        if secret_key.startswith(("sk_live_", "rk_live_")):
            raise ValueError("live Stripe keys are refused: this build only supports test mode")
        if not secret_key.startswith(("sk_test_", "rk_test_")):
            raise ValueError("BREACHALERT_STRIPE_SECRET_KEY must be a Stripe test key (sk_test_...)")
        if not webhook_secret or not price_id:
            raise ValueError("Stripe needs BREACHALERT_STRIPE_WEBHOOK_SECRET and BREACHALERT_STRIPE_PRICE_FAMILY")
        self._key, self._whsec, self._price = secret_key, webhook_secret, price_id
        self._client = client or httpx.Client(timeout=10.0)

    def __repr__(self) -> str:
        return "StripeBilling(key=***)"

    def _post(self, path: str, data: dict) -> dict:
        try:
            r = self._client.post(f"{self._API}{path}", data=data, auth=(self._key, ""))
        except httpx.HTTPError:
            raise RuntimeError("billing provider unreachable") from None
        if r.status_code >= 300:
            raise RuntimeError(f"billing provider rejected request ({r.status_code})")  # never include the body
        return r.json()

    def create_checkout(self, user_id: str, success_url: str, cancel_url: str) -> Checkout:
        s = self._post("/checkout/sessions", {
            "mode": "subscription", "client_reference_id": user_id, "line_items[0][price]": self._price,
            "line_items[0][quantity]": "1", "success_url": success_url, "cancel_url": cancel_url})
        return Checkout(s["id"], s["url"])

    def cancel_at_period_end(self, subscription_id: str) -> None:
        self._post(f"/subscriptions/{subscription_id}", {"cancel_at_period_end": "true"})

    def webhook_secret(self) -> str:
        return self._whsec


def build_provider(settings) -> BillingProvider:
    if settings.billing_provider == "mock":
        return MockBilling(settings.frontend_url)
    if settings.billing_provider == "stripe":
        return StripeBilling(settings.stripe_secret_key or "", settings.stripe_webhook_secret or "", settings.stripe_price_family or "")
    raise ValueError(f"unknown billing provider {settings.billing_provider!r}")
