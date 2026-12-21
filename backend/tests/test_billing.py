"""M10 billing, sandbox only: signatures, idempotency, duplicate-payment prevention, ordering, authorization."""

import json
import time

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from authkit import csrf, make_app, session_client, signup
from backend.app.billing import service, signature
from backend.app.billing.providers import MockBilling, StripeBilling, build_provider
from backend.app.db.models import BillingEvent, CheckoutSession, Plan, Subscription, User

B = "/api/v1/billing"
OTHER = "other@example.test"


def secret(app):
    return app.state.billing.webhook_secret() if getattr(app.state, "billing", None) else MockBilling("http://x").webhook_secret()


def post_event(app, etype, obj, *, eid=None, created=None, sign=True, secret_override=None, ts=None, raw=None):
    body = raw or json.dumps({"id": eid or f"evt_{time.time_ns()}", "type": etype, "created": created or int(time.time()),
                              "data": {"object": obj}}).encode()
    headers = {"stripe-signature": signature.sign(body, secret_override or secret(app), ts)} if sign else {}
    return TestClient(app).post(f"{B}/webhook", content=body, headers=headers), body


def plan_of(S, email="owner@example.test"):
    with S() as db:
        return db.scalar(select(User)).plan


def checkout(c):
    r = c.post(f"{B}/checkout", headers=csrf(c))
    assert r.status_code == 200, r.text
    return r.json()["checkout_url"].split("session=")[1]


def pay(c, sid, outcome="success"):
    return c.post(f"{B}/mock/pay", json={"session_id": sid, "outcome": outcome}, headers=csrf(c))


@pytest.fixture
def env(monkeypatch):
    app, S = make_app(monkeypatch)
    signup(app)
    return app, S, session_client(app)


# ---------------------------------------------------------------- signatures
def test_signature_roundtrip_and_rejections():
    body = b'{"a":1}'
    h = signature.sign(body, "whsec_x", 1000)
    assert signature.verify(body, h, "whsec_x", 300, now=1100)
    assert not signature.verify(body + b" ", h, "whsec_x", 300, now=1100)          # body changed by one byte
    assert not signature.verify(body, h, "whsec_y", 300, now=1100)                 # wrong secret
    assert not signature.verify(body, h, "whsec_x", 300, now=1401)                 # replay outside tolerance
    assert not signature.verify(body, h, "whsec_x", 300, now=600)                  # from the future
    for bad in (None, "", "garbage", "t=abc,v1=00", "v1=00", f"t=1000", "t=1000,v1=", "t=1000,t=1001,v1=" + h.split("v1=")[1]):
        assert not signature.verify(body, bad, "whsec_x", 300, now=1000), bad
    assert not signature.verify(body, h, "", 300, now=1000)                        # empty secret never verifies
    two = f"{h},v1=" + "0" * 64
    assert signature.verify(body, two, "whsec_x", 300, now=1000)                   # rotation: any v1 may match


def test_webhook_rejects_unsigned_badly_signed_stale_and_malformed(env):
    app, S, c = env
    sid = checkout(c)
    with S() as db:
        uid = db.scalar(select(User.id))
    obj = {"id": sid, "client_reference_id": uid, "payment_status": "paid", "subscription": "sub_1"}
    assert post_event(app, "checkout.session.completed", obj, sign=False)[0].status_code == 400
    assert post_event(app, "checkout.session.completed", obj, secret_override="whsec_attacker")[0].status_code == 400
    assert post_event(app, "checkout.session.completed", obj, ts=int(time.time()) - 3600)[0].status_code == 400
    r, _ = post_event(app, "x", {}, raw=b"not json")
    assert r.status_code == 400
    assert post_event(app, "x", {}, raw=b'{"id":"e","type":"t","data":{"object":[]}}')[0].status_code == 400
    assert TestClient(app).post(f"{B}/webhook", content=b"x" * 70000).status_code == 413
    assert plan_of(S) == Plan.FREE                                                  # nothing above changed anything
    with S() as db:
        assert db.scalar(select(func.count()).select_from(BillingEvent)) == 0


def test_webhook_needs_no_cookie_or_csrf_but_user_endpoints_do(env):
    app, S, c = env
    assert TestClient(app).post(f"{B}/checkout").status_code in (401, 403)
    assert c.post(f"{B}/checkout").status_code == 403                               # session but no CSRF header
    assert TestClient(app).post(f"{B}/webhook", content=b"{}").status_code == 400   # reachable, but unsigned


# ---------------------------------------------------------------- happy and failed paths
def test_successful_payment_upgrades_only_via_the_signed_webhook(env):
    app, S, c = env
    assert c.get(B).json()["plan"] == "free" and c.get(B).json()["sandbox"] is True
    sid = checkout(c)
    assert plan_of(S) == Plan.FREE                                                  # a checkout URL alone grants nothing
    assert pay(c, sid).status_code == 204
    assert plan_of(S) == Plan.FAMILY
    b = c.get(B).json()
    assert b["plan"] == "family" and b["subscription"]["status"] == "active"
    assert c.get("/api/v1/account").json()["plan_entitlements"]["max_watches"] == 5


def test_declined_payment_changes_nothing_and_allows_retry(env):
    app, S, c = env
    sid = checkout(c)
    assert pay(c, sid, "declined").status_code == 204
    assert plan_of(S) == Plan.FREE and c.get(B).json()["subscription"] is None
    assert pay(c, sid).status_code == 404                                           # that session is finished
    sid2 = checkout(c)
    assert sid2 != sid and pay(c, sid2).status_code == 204 and plan_of(S) == Plan.FAMILY


def test_cancel_downgrades_and_data_is_kept(env):
    app, S, c = env
    pay(c, checkout(c))
    assert c.post(f"{B}/cancel", headers=csrf(c)).status_code == 204
    assert plan_of(S) == Plan.FREE and c.get(B).json()["subscription"]["status"] == "canceled"
    assert c.post(f"{B}/cancel", headers=csrf(c)).status_code == 409                # nothing left to cancel
    assert c.get("/api/v1/account").json()["plan_entitlements"]["auto_scan"] is False


# ---------------------------------------------------------------- duplicates and abuse
def test_a_redelivered_event_is_applied_once(env):
    app, S, c = env
    sid = checkout(c)
    with S() as db:
        uid = db.scalar(select(User.id))
    obj = {"id": sid, "client_reference_id": uid, "payment_status": "paid", "subscription": "sub_dup"}
    r1, body = post_event(app, "checkout.session.completed", obj, eid="evt_fixed")
    assert r1.status_code == 200
    r2 = TestClient(app).post(f"{B}/webhook", content=body, headers={"stripe-signature": signature.sign(body, secret(app))})
    assert r2.status_code == 200                                                    # acknowledged so the provider stops retrying
    with S() as db:
        assert db.scalar(select(func.count()).select_from(BillingEvent)) == 1
        assert db.scalar(select(func.count()).select_from(Subscription)) == 1
        assert db.scalar(select(BillingEvent.outcome)) == "plan_upgraded"


def test_cannot_start_a_second_checkout_while_subscribed_and_pending_checkout_is_reused(env):
    app, S, c = env
    first = checkout(c)
    assert checkout(c) == first                                                     # double-click / second tab: same session
    pay(c, first)
    assert c.post(f"{B}/checkout", headers=csrf(c)).status_code == 409


def test_two_paid_checkouts_for_one_user_keep_one_subscription_and_flag_the_extra(env):
    app, S, c = env
    sid1 = checkout(c)
    with S() as db:                                                                  # simulate a 2nd session that was open in another tab
        uid = db.scalar(select(User.id))
        db.add(CheckoutSession(id="cs_mock_second", user_id=uid, provider="mock", url="u", status="pending",
                               created_at=db.scalar(select(CheckoutSession.created_at)), expires_at=db.scalar(select(CheckoutSession.expires_at))))
        db.commit()
    pay(c, sid1)
    r, _ = post_event(app, "checkout.session.completed",
                      {"id": "cs_mock_second", "client_reference_id": uid, "payment_status": "paid", "subscription": "sub_other"})
    assert r.status_code == 200
    with S() as db:
        assert db.scalar(select(func.count()).select_from(Subscription)) == 1
        assert db.scalar(select(Subscription.provider_subscription_id)) != "sub_other"
        assert "duplicate_subscription" in set(db.scalars(select(BillingEvent.outcome)))


def test_events_for_sessions_we_did_not_issue_or_for_other_users_are_refused(env):
    app, S, c = env
    sid = checkout(c)
    with S() as db:
        uid = db.scalar(select(User.id))
    # unknown session id, a real session claimed for a different user, and an unpaid completion
    assert post_event(app, "checkout.session.completed", {"id": "cs_fake", "client_reference_id": uid, "payment_status": "paid"})[0].status_code == 200
    post_event(app, "checkout.session.completed", {"id": sid, "client_reference_id": "someone-else", "payment_status": "paid"})
    assert plan_of(S) == Plan.FREE
    post_event(app, "checkout.session.completed", {"id": sid, "client_reference_id": uid, "payment_status": "unpaid"})
    assert plan_of(S) == Plan.FREE
    with S() as db:
        assert db.scalar(select(CheckoutSession.status)) == "failed"


def test_mock_pay_is_owner_only_and_closed_in_production(monkeypatch):
    app, S = make_app(monkeypatch)
    signup(app); signup(app, OTHER)
    a, b = session_client(app), session_client(app, OTHER)
    sid = checkout(a)
    assert pay(b, sid).status_code == 404                                           # someone else's session
    assert plan_of(S) == Plan.FREE
    prod, _ = make_app(monkeypatch, ENV="production")
    assert TestClient(prod).post(f"{B}/mock/pay", json={"session_id": "x", "outcome": "success"}).status_code in (401, 403, 404)


def test_out_of_order_subscription_events_do_not_undo_newer_state(env):
    app, S, c = env
    pay(c, checkout(c))
    with S() as db:
        sub_id = db.scalar(select(Subscription.provider_subscription_id))
    now = int(time.time())
    post_event(app, "customer.subscription.updated", {"id": sub_id, "status": "past_due"}, created=now + 20)
    r, _ = post_event(app, "customer.subscription.updated", {"id": sub_id, "status": "active"}, created=now + 10)   # older, late
    with S() as db:
        assert db.scalar(select(Subscription.status)) == "past_due"
        assert "ignored_out_of_order" in set(db.scalars(select(BillingEvent.outcome)))
    post_event(app, "customer.subscription.deleted", {"id": sub_id}, created=now + 30)
    assert plan_of(S) == Plan.FREE
    post_event(app, "customer.subscription.updated", {"id": sub_id, "status": "active"}, created=now + 15)   # stale: stays free
    assert plan_of(S) == Plan.FREE


def test_account_deletion_removes_billing_rows(env):
    app, S, c = env
    pay(c, checkout(c))
    assert c.request("DELETE", "/api/v1/account", headers=csrf(c)).status_code == 204
    with S() as db:
        assert db.scalar(select(func.count()).select_from(Subscription)) == 0
        assert db.scalar(select(func.count()).select_from(CheckoutSession)) == 0


# ---------------------------------------------------------------- providers and readiness
def test_live_stripe_keys_are_refused_and_secrets_stay_out_of_repr():
    with pytest.raises(ValueError, match="live"):
        StripeBilling("sk_live_abc", "whsec_x", "price_1")
    with pytest.raises(ValueError):
        StripeBilling("pk_test_abc", "whsec_x", "price_1")
    with pytest.raises(ValueError):
        StripeBilling("sk_test_abc", "", "price_1")
    assert "sk_test_secret" not in repr(StripeBilling("sk_test_secret", "whsec_x", "price_1"))


def test_stripe_checkout_request_shape_and_error_hygiene():
    seen = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen["url"], seen["body"], seen["auth"] = str(req.url), req.content.decode(), req.headers["authorization"]
        if "fail" in seen["body"]:
            return httpx.Response(402, json={"error": {"message": "secret detail"}})
        return httpx.Response(200, json={"id": "cs_test_1", "url": "https://checkout.stripe.com/c/pay/cs_test_1"})

    p = StripeBilling("sk_test_k", "whsec_x", "price_fam", client=httpx.Client(transport=httpx.MockTransport(handler)))
    co = p.create_checkout("user-1", "https://app/ok", "https://app/no")
    assert co.url.startswith("https://checkout.stripe.com/") and seen["url"] == "https://api.stripe.com/v1/checkout/sessions"
    assert "client_reference_id=user-1" in seen["body"] and "price_fam" in seen["body"] and "mode=subscription" in seen["body"]
    with pytest.raises(RuntimeError) as e:
        p.create_checkout("fail", "a", "b")
    assert "secret detail" not in str(e.value)                                      # provider bodies are never propagated


def test_ready_reports_billing_and_flags_bad_stripe_config(monkeypatch):
    app, _ = make_app(monkeypatch)
    assert TestClient(app).get("/ready").json()["billing"] == {"provider": "mock"}
    bad, _ = make_app(monkeypatch, BILLING_PROVIDER="stripe", STRIPE_SECRET_KEY="sk_live_nope")
    r = TestClient(bad).get("/ready")
    assert "stripe_config_invalid" in r.json()["problems"] and r.status_code == 503
    prod, _ = make_app(monkeypatch, ENV="production", BILLING_PROVIDER="mock")
    assert "billing_mock_in_production" in TestClient(prod).get("/ready").json()["warnings"]
