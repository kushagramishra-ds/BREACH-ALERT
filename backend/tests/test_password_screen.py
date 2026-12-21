"""Breached-password screening: k-anonymity privacy, caching, fail-open and enforcement at every password entry point."""

import logging
import os

import httpx
import pytest
import redis as redis_lib
from fastapi.testclient import TestClient

from authkit import API, EMAIL, PW, confirm, csrf, login, make_app, reg, session_client, signup
from backend.app.core import config
from backend.app.providers.pwned_passwords import PwnedPasswordsClient, sha1_hex
from backend.app.services import password_screen as ps
from backend.app.services.password_screen import PasswordScreen

BAD = "Password-in-a-breach-1"        # pretend this is in the breach corpus
GOOD = "unusual-horse-staple-battery-42"


class FakeHibp:
    """Stands in for api.pwnedpasswords.com at the HTTP layer and records every request."""

    def __init__(self, bad=(BAD,), mode="ok"):
        self.requests, self.mode = [], mode
        self.bad = {sha1_hex(p) for p in bad}

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.mode == "timeout":
            raise httpx.ConnectTimeout("t", request=request)
        if self.mode == "500":
            return httpx.Response(503)
        if self.mode == "malformed":
            return httpx.Response(200, text="ABCDE:notanumber")
        prefix = request.url.path.rsplit("/", 1)[-1]
        lines = [f"{h[5:]}:{(i + 1) * 7}" for i, h in enumerate(sorted(self.bad)) if h.startswith(prefix)]
        lines += ["0123456789ABCDEF0123456789ABCDEF012:0", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:3"]  # padding + noise
        return httpx.Response(200, text="\r\n".join(lines))

    def client(self):
        return PwnedPasswordsClient(client=httpx.Client(transport=httpx.MockTransport(self.handler)))


@pytest.fixture
def real_redis():
    url = os.environ.get("BREACHALERT_TEST_REDIS_URL")
    if not url:
        pytest.skip("BREACHALERT_TEST_REDIS_URL not set (real Redis required, no fakes)")
    r = redis_lib.Redis.from_url(url)

    def clean():
        for k in list(r.scan_iter("ba:pwned:*")):
            r.delete(k)
    clean()
    yield r
    clean()


# ------------------------------------------------------------------ screen: privacy, caching, fail-open
def test_hit_miss_and_padding():
    hibp = FakeHibp()
    s = PasswordScreen(hibp.client())
    assert s.is_compromised(BAD) is True and s.is_compromised(GOOD) is False
    pad = FakeHibp(bad=())
    pad.handler = lambda r: httpx.Response(200, text=f"{sha1_hex('x')[5:]}:0\r\n")   # count 0 == padding, not a hit
    assert PasswordScreen(PwnedPasswordsClient(client=httpx.Client(transport=httpx.MockTransport(pad.handler)))).is_compromised("x") is False


def test_only_the_five_character_prefix_leaves_the_process():
    hibp = FakeHibp()
    PasswordScreen(hibp.client()).is_compromised(BAD)
    (req,) = hibp.requests
    digest = sha1_hex(BAD)
    wire = f"{req.method} {req.url} {dict(req.headers)} {req.content!r}"
    assert req.url.path == f"/range/{digest[:5]}" and req.url.query == b"" and req.headers["add-padding"] == "true"
    for secret in (BAD, digest, digest[5:], digest[:6]):
        assert secret not in wire and secret.lower() not in wire.lower()
    assert req.url.scheme == "https" and req.method == "GET"


def test_results_are_cached_by_prefix_and_never_contain_the_password(real_redis):
    hibp = FakeHibp()
    s = PasswordScreen(hibp.client(), real_redis, ttl_seconds=600)
    assert s.is_compromised(BAD) is True and s.is_compromised(BAD) is True
    assert len(hibp.requests) == 1                                       # second answer came from Redis
    key = ps.KEY + sha1_hex(BAD)[:5]
    assert 0 < real_redis.ttl(key) <= 600
    # another password sharing the prefix is answered from the same entry
    twin = sha1_hex(BAD)[:5]
    assert s.is_compromised(BAD) is True
    stored = real_redis.get(key)
    assert BAD.encode() not in stored and sha1_hex(BAD).encode() not in stored
    assert [k.decode() for k in real_redis.scan_iter(ps.KEY + "*")] == [ps.KEY + twin]


@pytest.mark.parametrize("mode", ["timeout", "500", "malformed"])
def test_fails_open_and_does_not_cache_failures(mode, real_redis, applogs):
    hibp = FakeHibp(mode=mode)
    s = PasswordScreen(hibp.client(), real_redis)
    with applogs.at_level(logging.WARNING, logger="breachalert.password_screen"):
        assert s.is_compromised(BAD) is None                              # unknown, so callers allow it
    assert "fail open" in applogs.text and BAD not in applogs.text and sha1_hex(BAD) not in applogs.text
    assert real_redis.get(ps.KEY + sha1_hex(BAD)[:5]) is None
    hibp.mode = "ok"
    assert s.is_compromised(BAD) is True                                  # recovers on the next call


def test_a_broken_cache_never_blocks_the_check(applogs):
    dead = redis_lib.Redis(host="127.0.0.1", port=1, socket_connect_timeout=0.2)
    s = PasswordScreen(FakeHibp().client(), dead)
    with applogs.at_level(logging.WARNING, logger="breachalert.password_screen"):
        assert s.is_compromised(BAD) is True and s.is_compromised(GOOD) is False
    assert "cache read failed" in applogs.text and "redis://" not in applogs.text


def test_cache_write_budget_bounds_redis_growth(real_redis, applogs):
    hibp = FakeHibp()
    s = PasswordScreen(hibp.client(), real_redis, write_budget_per_hour=2)
    for i in range(6):
        s.is_compromised(f"distinct-password-{i}")
    assert len(list(real_redis.scan_iter(ps.KEY + "*"))) <= 2           # later prefixes are answered but not stored


def test_disabled_screen_does_nothing():
    s = PasswordScreen(None)
    assert s.enabled is False and s.is_compromised(BAD) is None


def test_enabled_by_default_with_a_short_timeout():
    assert config.Settings.model_fields["pwned_passwords_enabled"].default is True
    assert config.Settings.model_fields["pwned_passwords_timeout_seconds"].default <= 5


# ------------------------------------------------------------------ enforcement
def screened(monkeypatch, hibp=None, **kw):
    app, Session = make_app(monkeypatch, **kw)
    hibp = hibp or FakeHibp()
    app.state.password_screen = PasswordScreen(hibp.client())
    return app, Session, hibp


def test_registration_rejects_breached_passwords_identically_for_every_address(monkeypatch):
    app, _, hibp = screened(monkeypatch)
    signup(app, "taken@example.test")
    new, existing = reg(app, "fresh@example.test", BAD), reg(app, "taken@example.test", BAD)
    assert new.status_code == existing.status_code == 422
    assert new.json() == existing.json() and new.json()["error_type"] == "password-compromised"
    assert "count" not in new.text and str(sha1_hex(BAD)[5:]) not in new.text
    assert app.state.senders["email"].sent == [m for m in app.state.senders["email"].sent if m.subject.startswith("Confirm")]


def test_rejected_attempts_do_not_burn_the_mail_quota_or_send_mail(monkeypatch):
    app, _, _ = screened(monkeypatch)
    for _ in range(5):
        assert reg(app, pw=BAD).status_code == 422
    assert not hasattr(app.state, "senders") or app.state.senders["email"].sent == []
    assert reg(app, pw=GOOD).status_code == 202                            # not rate limited by the five rejections


def test_confirming_with_a_breached_password_keeps_the_link_usable(monkeypatch):
    app, _, _ = screened(monkeypatch)
    token = reg(app, pw=GOOD).json()["dev_verification_token"]
    assert confirm(app, token, BAD).status_code == 422
    assert login(app, pw=GOOD).status_code == 403                          # still unverified: the rejected call changed nothing
    assert confirm(app, token, GOOD).status_code == 204
    assert login(app, pw=GOOD).status_code == 200 and login(app, pw=BAD).status_code == 401


def test_reset_rejects_breached_passwords_without_consuming_the_token(monkeypatch):
    app, _, _ = screened(monkeypatch)
    signup(app, pw=GOOD)
    tok = TestClient(app).post(f"{API}/password-reset/request", json={"email": EMAIL}).json()["dev_reset_token"]
    c = TestClient(app)
    assert c.post(f"{API}/password-reset/confirm", json={"token": tok, "new_password": BAD}).status_code == 422
    assert login(app, pw=GOOD).status_code == 200                          # password unchanged
    assert c.post(f"{API}/password-reset/confirm", json={"token": tok, "new_password": "another-unusual-passphrase-7"}).status_code == 204


def test_password_change_rejects_breached_passwords(monkeypatch):
    app, _, _ = screened(monkeypatch)
    signup(app, pw=GOOD)
    c = session_client(app, pw=GOOD)
    bad = c.post(f"{API}/password", json={"current_password": GOOD, "new_password": BAD}, headers=csrf(c))
    assert bad.status_code == 422 and bad.json()["error_type"] == "password-compromised"
    assert login(app, pw=GOOD).status_code == 200
    ok = c.post(f"{API}/password", json={"current_password": GOOD, "new_password": "another-unusual-passphrase-7"}, headers=csrf(c))
    assert ok.status_code == 204


@pytest.mark.parametrize("mode", ["timeout", "500", "malformed"])
def test_every_entry_point_fails_open_when_hibp_is_down(monkeypatch, mode):
    app, _, hibp = screened(monkeypatch, FakeHibp(mode=mode))
    token = reg(app, pw=BAD).json()["dev_verification_token"]              # registration
    assert confirm(app, token, BAD).status_code == 204                      # verification
    c = session_client(app, pw=BAD)
    assert c.post(f"{API}/password", json={"current_password": BAD, "new_password": "Password-in-a-breach-2"}, headers=csrf(c)).status_code == 204
    tok = TestClient(app).post(f"{API}/password-reset/request", json={"email": EMAIL}).json()["dev_reset_token"]
    assert TestClient(app).post(f"{API}/password-reset/confirm", json={"token": tok, "new_password": BAD}).status_code == 204   # reset


def test_login_is_never_screened_so_existing_users_are_not_locked_out(monkeypatch):
    app, _, hibp = screened(monkeypatch, FakeHibp(mode="ok"))
    signup(app, pw=GOOD)
    hibp.bad = {sha1_hex(GOOD)}                                              # the password later shows up in a new breach
    n = len(hibp.requests)
    assert login(app, pw=GOOD).status_code == 200 and len(hibp.requests) == n


def test_no_password_or_hash_reaches_logs_or_audit(monkeypatch, applogs):
    app, Session, hibp = screened(monkeypatch, FakeHibp(mode="500"))
    with applogs.at_level(logging.DEBUG):
        reg(app, pw=BAD)
    assert "fail open" in applogs.text
    from sqlalchemy import select
    from backend.app.db.models import AuditEvent
    blob = applogs.text + " ".join(str(v) for e in Session().scalars(select(AuditEvent)) for v in (e.event, e.detail, e.acct_digest))
    assert BAD not in blob and sha1_hex(BAD) not in blob and sha1_hex(BAD)[:5] not in blob
