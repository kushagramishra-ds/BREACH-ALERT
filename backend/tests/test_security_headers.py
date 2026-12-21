"""Security headers on every API response, and cookies/HSTS validated over REAL TLS (self-signed certificate)."""

import datetime as dt
import ipaddress
import os
import subprocess
import sys
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from authkit import EMAIL, PW, ROOT, login, make_app, signup
from test_proxy_headers import free_port

REQUIRED = {"x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "x-frame-options": "DENY",
            "cross-origin-resource-policy": "same-origin", "cross-origin-opener-policy": "same-origin"}


def api_headers_ok(h):
    for k, v in REQUIRED.items():
        assert h[k] == v, k
    csp = h["content-security-policy"]
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    assert "geolocation=()" in h["permissions-policy"]


def test_every_kind_of_api_answer_carries_the_headers(monkeypatch):
    app, _ = make_app(monkeypatch)
    signup(app)
    c = TestClient(app)
    answers = [c.get("/health"), c.get("/ready"), c.get("/api/v1/auth/me"),                       # 401
              c.post("/api/v1/auth/login", json={"email": "a", "password": ""}),                    # 422
              c.post("/api/v1/auth/login", json={"email": EMAIL, "password": "wrong-password-12"}),  # 401
              c.get("/api/v1/does-not-exist"), login(app)]                                          # 404, 200
    assert [a.status_code for a in answers][:3] == [200, 200, 401] and 404 in [a.status_code for a in answers]
    for a in answers:
        api_headers_ok(a.headers)
    assert all(a.headers["cache-control"] == "no-store" for a in answers if a.url.path.startswith("/api"))


def test_hsts_only_in_production_and_without_preload(monkeypatch):
    app, _ = make_app(monkeypatch)
    assert "strict-transport-security" not in TestClient(app).get("/health").headers
    prod, _ = make_app(monkeypatch, ENV="production")
    h = TestClient(prod).get("/health").headers["strict-transport-security"]
    assert h == "max-age=31536000; includeSubDomains" and "preload" not in h
    forced, _ = make_app(monkeypatch, HSTS="true")
    assert "strict-transport-security" in TestClient(forced).get("/health").headers
    off, _ = make_app(monkeypatch, ENV="production", HSTS="false")
    assert "strict-transport-security" not in TestClient(off).get("/health").headers


def test_api_docs_exist_in_development_only(monkeypatch):
    dev, _ = make_app(monkeypatch)
    assert TestClient(dev).get("/docs").status_code == 200
    assert "content-security-policy" not in TestClient(dev).get("/docs").headers      # Swagger needs its CDN scripts
    prod, _ = make_app(monkeypatch, ENV="production")
    c = TestClient(prod)
    assert [c.get(p).status_code for p in ("/docs", "/redoc", "/openapi.json")] == [404, 404, 404]


def test_a_handler_cannot_lose_the_headers_by_setting_its_own(monkeypatch):
    app, _ = make_app(monkeypatch)
    r = TestClient(app).post("/api/v1/auth/logout")        # 401 problem response built by our error handler
    api_headers_ok(r.headers)


# ------------------------------------------------------------------ real TLS
def self_signed(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=1))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    (tmp_path / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                                         serialization.NoEncryption()))
    return tmp_path / "cert.pem", tmp_path / "key.pem"


@pytest.fixture
def tls_server(tmp_path):
    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import sessionmaker
    from backend.app.db.base import Base
    from backend.app.db.models import User
    from backend.app.services.auth import register
    url = f"sqlite:///{tmp_path / 't.db'}"
    eng = create_engine(url)
    Base.metadata.create_all(eng)
    with sessionmaker(bind=eng)() as db:                   # a verified production user (no mail is possible in this test)
        u = register(db, EMAIL, PW).user
        from datetime import datetime, timezone
        u.email_verified_at = datetime.now(timezone.utc)
        db.commit()
    cert, key = self_signed(tmp_path)
    port = free_port()
    env = {**os.environ, "BREACHALERT_DATABASE_URL": url, "BREACHALERT_THROTTLE_BACKEND": "database", "BREACHALERT_REDIS_URL": "",
           "BREACHALERT_PWNED_PASSWORDS_ENABLED": "false", "BREACHALERT_ENV": "production", "BREACHALERT_PORT": str(port),
           "BREACHALERT_SSL_CERTFILE": str(cert), "BREACHALERT_SSL_KEYFILE": str(key)}
    proc = subprocess.Popen([sys.executable, "-m", "backend.app.asgi"], cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"https://127.0.0.1:{port}"
    for _ in range(100):
        try:
            if httpx.get(base + "/health", verify=str(cert), timeout=1).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.2)
    yield base, str(cert), port
    proc.terminate()
    proc.wait(timeout=10)


def test_https_cookies_and_headers_in_production_over_real_tls(tls_server):
    base, cert, port = tls_server
    with httpx.Client(base_url=base, verify=cert) as c:
        r = c.post("/api/v1/auth/login", json={"email": EMAIL, "password": PW})
        assert r.status_code == 200
        cookies = {x.split("=", 1)[0]: x for x in r.headers.get_list("set-cookie")}
        sess = cookies["__Host-ba_session"].lower()
        assert "secure" in sess and "httponly" in sess and "samesite=lax" in sess and "path=/" in sess
        assert "domain" not in sess and "max-age=43200" in sess            # __Host- forbids Domain; lifetime = session TTL
        csrf = cookies["ba_csrf"].lower()
        assert "secure" in csrf and "samesite=lax" in csrf and "httponly" not in csrf   # readable by the app's JS on purpose
        assert "ba_session=" not in " ".join(cookies)                        # no un-prefixed, insecure twin
        assert r.headers["strict-transport-security"] == "max-age=31536000; includeSubDomains"
        api_headers_ok(r.headers)
        assert "server" not in r.headers                                      # no server banner
        me = c.get("/api/v1/auth/me")
        assert me.status_code == 200 and me.json()["email"] == EMAIL          # the Secure cookie round-trips over TLS
        # CSRF still enforced on state changes, then logout kills the session server-side
        assert c.post("/api/v1/auth/logout").status_code == 403
        assert c.post("/api/v1/auth/logout", headers={"X-CSRF-Token": c.cookies.get("ba_csrf")}).status_code == 204
        assert c.get("/api/v1/auth/me").status_code == 401
    assert httpx.get(base + "/docs", verify=cert).status_code == 404


def test_the_secure_session_cookie_is_not_accepted_back_over_plain_http_by_a_compliant_client(tls_server):
    """Browsers drop `Secure` cookies on http://; httpx's cookie jar follows the same rule."""
    base, cert, port = tls_server
    with httpx.Client(base_url=base, verify=cert) as c:
        c.post("/api/v1/auth/login", json={"email": EMAIL, "password": PW})
        assert c.cookies.get("__Host-ba_session")
        plain = httpx.Request("GET", f"http://127.0.0.1:{port}/api/v1/auth/me")
        c.cookies.set_cookie_header(plain)
        assert "__Host-ba_session" not in plain.headers.get("cookie", "")
