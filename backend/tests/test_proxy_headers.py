"""Client-IP trust, tested against a REAL uvicorn process (the in-process TestClient bypasses uvicorn's own
proxy-header middleware, which is exactly where the spoofing bug lived)."""

import os
import socket
import subprocess
import sys
import time

import httpx
import pytest

from authkit import ROOT

LOGIN = "/api/v1/auth/login"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start(tmp_path, *, hops, cli=False):
    port = free_port()
    env = {**os.environ, "BREACHALERT_DATABASE_URL": f"sqlite:///{tmp_path / 'p.db'}", "BREACHALERT_THROTTLE_BACKEND": "database",
           "BREACHALERT_REDIS_URL": "", "BREACHALERT_PWNED_PASSWORDS_ENABLED": "false", "BREACHALERT_PORT": str(port),
           "BREACHALERT_TRUSTED_PROXY_HOPS": str(hops), "BREACHALERT_ENV": "development"}
    cmd = ([sys.executable, "-m", "uvicorn", "backend.app.asgi:app", "--port", str(port)] if cli
           else [sys.executable, "-m", "backend.app.asgi"])      # cli=True is uvicorn's DEFAULT (proxy headers on)
    proc = subprocess.Popen(cmd, cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            if httpx.get(base + "/health", timeout=1).status_code == 200:
                return proc, base
        except httpx.HTTPError:
            time.sleep(0.2)
    proc.kill()
    raise RuntimeError("server did not start")


@pytest.fixture
def server(tmp_path, request):
    procs = []

    def _start(**kw):
        proc, base = start(tmp_path, **kw)
        procs.append(proc)
        return base
    yield _start
    for p in procs:
        p.terminate()
        p.wait(timeout=10)


def attempts(base, headers_for, n=8, email="victim@example.test"):
    """n wrong-password logins for one account; returns the status codes."""
    out = []
    for i in range(n):
        r = httpx.post(base + LOGIN, json={"email": email, "password": f"wrong-password-{i}"}, headers=headers_for(i), timeout=10)
        out.append(r.status_code)
    return out


EXPECT_LOCK = [401] * 5 + [429] * 3


@pytest.mark.parametrize("header", ["X-Forwarded-For", "X-Real-IP", "Forwarded", "X-Client-IP", "True-Client-IP", "CF-Connecting-IP"])
def test_supported_entry_point_ignores_client_supplied_address_headers_by_default(server, header):
    base = server(hops=0)
    value = lambda i: f"for=203.0.113.{i}" if header == "Forwarded" else f"203.0.113.{i}"  # noqa: E731
    assert attempts(base, lambda i: {header: value(i)}) == EXPECT_LOCK    # rotating the header buys no extra guesses


def test_a_prepended_spoof_cannot_hide_the_address_the_trusted_proxy_appended(server):
    base = server(hops=1)
    # the proxy appends the real peer last; everything before it is attacker-controlled
    assert attempts(base, lambda i: {"X-Forwarded-For": f"10.9.8.{i}, 198.51.100.7"}) == EXPECT_LOCK


def test_with_one_trusted_hop_different_proxy_appended_addresses_are_different_clients(server):
    base = server(hops=1)
    assert attempts(base, lambda i: {"X-Forwarded-For": f"198.51.100.{i}"}, n=8) == [401] * 8   # the proxy's word is trusted


def test_malformed_forwarding_headers_never_break_login(server):
    junk = ["", ",", ", ,,", "a,b,c,", "::1, ::ffff:1.2.3.4", "x" * 4000, "1.2.3.4:99999"]
    for hops in (0, 1):
        base = server(hops=hops)
        for j in junk:
            r = httpx.post(base + LOGIN, json={"email": "a@example.test", "password": "wrong-password-1"},
                           headers={"X-Forwarded-For": j} if j else {}, timeout=10)
            assert r.status_code in (401, 429), (hops, j[:20], r.status_code)


def test_control_uvicorns_default_launch_is_spoofable(server):
    """Why the entry point exists: uvicorn's default trusts 127.0.0.1 and lets the client choose its address.
    If this ever fails, uvicorn's default changed and the --no-proxy-headers guidance can be revisited."""
    base = server(hops=0, cli=True)
    codes = attempts(base, lambda i: {"X-Forwarded-For": f"203.0.113.{i}"})
    assert 429 not in codes
