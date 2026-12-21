"""Small, bounded local load test (a few hundred requests). Usage: python deploy/loadtest.py http://localhost:8080
Needs the seeded demo account (staging stack). Not a stress test: fixed request counts, modest concurrency."""
import statistics, sys, time
from concurrent.futures import ThreadPoolExecutor
import httpx

B = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080"
CREDS = {"email": "demo@example.test", "password": "demo-password-123"}


def pct(xs, p):
    xs = sorted(xs); return xs[min(len(xs) - 1, int(len(xs) * p))]


def run(name, fn, n, conc):
    lat, bad = [], 0
    def one(_):
        t = time.perf_counter()
        try: ok = fn()
        except Exception: ok = False
        return (time.perf_counter() - t) * 1000, ok
    t0 = time.perf_counter()
    with ThreadPoolExecutor(conc) as ex:
        for ms, ok in ex.map(one, range(n)):
            lat.append(ms); bad += (not ok)
    dur = time.perf_counter() - t0
    print(f"{name:34s} n={n:4d} c={conc:2d} ok={n-bad:4d} rps={n/dur:6.1f} p50={statistics.median(lat):7.1f}ms p95={pct(lat,.95):7.1f}ms max={max(lat):7.1f}ms")


def session():
    c = httpx.Client(base_url=B, timeout=30)
    assert c.post("/api/v1/auth/login", json=CREDS).status_code == 200
    return c

web = httpx.Client(base_url=B, timeout=30)
run("liveness GET /api/v1/health", lambda: web.get("/api/v1/health").status_code == 200, 300, 10)
run("static page GET /login (Next)", lambda: web.get("/login").status_code == 200, 200, 10)
s = session()
run("authed GET /watches (DB read)", lambda: s.get("/api/v1/watches").status_code == 200, 300, 10)
run("authed GET /exposures", lambda: s.get("/api/v1/exposures").status_code == 200, 200, 10)
run("login, correct pw (Argon2+DB+Redis)", lambda: httpx.post(B + "/api/v1/auth/login", json=CREDS, timeout=60).status_code == 200, 40, 8)
run("anonymous GET /auth/me (401 path)", lambda: web.get("/api/v1/auth/me").status_code == 401, 200, 10)
