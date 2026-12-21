"""Authorization sweep: every route is private unless it is on an explicit public allowlist, and
one user can never read or change another user's data."""

import re

from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from authkit import csrf, make_app, session_client, signup

PUBLIC = {
    ("GET", "/health"), ("GET", "/ready"), ("GET", "/api/v1/health"),
    ("POST", "/api/v1/auth/register"), ("POST", "/api/v1/auth/login"), ("POST", "/api/v1/auth/verify-email"),
    ("POST", "/api/v1/auth/verify-email/resend"), ("POST", "/api/v1/auth/password-reset/request"),
    ("POST", "/api/v1/auth/password-reset/confirm"),
    ("POST", "/api/v1/billing/webhook"),            # authenticated by signature, tested in test_billing.py
}


def concrete(path: str) -> str:
    return re.sub(r"\{[^}]+\}", "x", path)


def test_every_route_rejects_anonymous_callers_unless_allowlisted(monkeypatch):
    app, _ = make_app(monkeypatch)
    c = TestClient(app, raise_server_exceptions=False)
    seen_public, checked = set(), 0
    for path, ops in app.openapi()["paths"].items():                       # FastAPI wraps included routers: use the schema
        for m in ops:
            m = m.upper()
            if m not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                continue
            key = (m, path)
            resp = c.request(m, concrete(path), json={})
            if key in PUBLIC:
                seen_public.add(key)
                continue
            checked += 1
            assert resp.status_code in (401, 403), f"{m} {path} answered {resp.status_code} to an anonymous caller"
    assert checked >= 25
    infra = {("GET", "/health"), ("GET", "/ready")}                          # not in the OpenAPI schema
    assert seen_public == PUBLIC - infra, f"allowlist drifted: {(PUBLIC - infra) ^ seen_public}"   # a renamed/removed public route is noticed


def test_users_cannot_touch_each_others_data(monkeypatch):
    app, _ = make_app(monkeypatch)
    signup(app); signup(app, "second@example.test")
    a, b = session_client(app), session_client(app, "second@example.test")
    wid = a.post("/api/v1/watches", json={"email": "mine@example.test"}, headers=csrf(a)).json()["id"]
    for method, path, kw in (("GET", f"/api/v1/watches/{wid}", {}), ("DELETE", f"/api/v1/watches/{wid}", {}),
                             ("POST", f"/api/v1/watches/{wid}/scan", {}), ("GET", f"/api/v1/watches/{wid}/scans", {}),
                             ("POST", f"/api/v1/watches/{wid}/resend-verification", {}),
                             ("POST", f"/api/v1/watches/{wid}/verify", {"json": {"token": "x" * 20}})):
        r = b.request(method, path, headers=csrf(b), **kw)
        assert r.status_code == 404, (method, path, r.status_code)                  # not 403: existence is not revealed
    assert b.get("/api/v1/watches").json()["items"] == []
    assert a.get(f"/api/v1/watches/{wid}").status_code == 200                       # and A still has it
