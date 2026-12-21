"""Milestone 7: cache, queue, rate limiter, worker, scheduler, health."""

from datetime import datetime, timezone

import pytest

from backend.app.jobs.cache import LookupCache
from backend.app.jobs.handler import LookupJobHandler
from backend.app.jobs.job_queue import DEAD, JobQueue, Job
from backend.app.jobs.rate_limit import ProviderRateLimiter
from backend.app.jobs.scheduler import Scheduler
from backend.app.jobs.worker import HEARTBEAT_KEY, Worker
from backend.app.providers.base import LookupOutcome as O, LookupRequest, LookupResult, NormalizedBreach

EMAIL = "alex@example.test"
BREACH = NormalizedBreach("FictionalNotes", "2026-02-01", "2026-03-01", ("Email addresses",))
T0 = 1_800_000_000.0


def res(outcome, **kw):
    kw.setdefault("provider", "p")
    return LookupResult(outcome=outcome, **kw)


class Scripted:
    """Provider whose responses are scripted; counts calls."""
    name = "p"
    simulated = True

    def __init__(self, *results):
        self.results, self.calls = list(results), 0

    def lookup(self, request):
        self.calls += 1
        r = self.results[min(self.calls - 1, len(self.results) - 1)]
        if isinstance(r, Exception):
            raise r
        return r


def make_worker(r, provider, *, rpm=100, cache=True, resolve=None, **kw):
    q = JobQueue(r, lease_seconds=120)
    handler = LookupJobHandler(
        resolve or (lambda job: LookupRequest(job.watch_id, EMAIL, True)),
        provider,
        cache=LookupCache(r, 3600, digest_fn=lambda e: "d_" + e) if cache else None,
    )
    w = Worker(q, ProviderRateLimiter(r, "p", rpm), handler, r, jitter=lambda: 0.0,
               backoff_base=30, backoff_max=900, **kw)
    return q, w


# --- cache --------------------------------------------------------------------

def test_cache_roundtrip_ttl_and_no_email_in_keys(r):
    c = LookupCache(r, 3600, digest_fn=lambda e: "digest123")
    ok = res(O.MATCH, breaches=(BREACH,), http_status=200)
    assert c.put(EMAIL, ok) is True
    got = c.get("p", False, EMAIL)
    assert got.outcome is O.MATCH and got.breaches == (BREACH,) and got.extra == {"cached": True}
    keys = r.keys("*")
    assert keys and all("example.test" not in k and "alex" not in k for k in keys)
    assert 0 < r.ttl(keys[0]) <= 3600
    assert all(EMAIL not in (r.get(k) or "") for k in keys)


@pytest.mark.parametrize("o", [O.RATE_LIMITED, O.UNAVAILABLE, O.TIMEOUT, O.UNAUTHORIZED, O.MALFORMED, O.CONSENT_REQUIRED])
def test_failures_are_never_cached(r, o):
    c = LookupCache(r, 60, digest_fn=lambda e: "d")
    assert c.put(EMAIL, res(o)) is False and r.keys("*") == []


def test_simulated_and_real_results_never_mix(r):
    c = LookupCache(r, 60, digest_fn=lambda e: "d")
    c.put(EMAIL, res(O.MATCH, breaches=(BREACH,), simulated=True))
    assert c.get("p", False, EMAIL) is None and c.get("p", True, EMAIL).simulated is True


def test_corrupt_cache_entry_is_dropped(r):
    c = LookupCache(r, 60, digest_fn=lambda e: "d")
    r.set("ba:cache:lookup:p:real:d", "{not json")
    assert c.get("p", False, EMAIL) is None and r.keys("*") == []


# --- queue ---------------------------------------------------------------------

def test_enqueue_dedupes_per_watch_and_payload_has_no_email(r):
    q = JobQueue(r)
    j = q.enqueue("w1", now=T0)
    assert j and q.enqueue("w1", now=T0) is None and q.enqueue("w2", now=T0)
    assert q.stats()["ready"] == 2
    assert all("@" not in x for x in r.lrange("ba:q:ready", 0, -1))


def test_ack_clears_dedupe_so_watch_can_requeue(r):
    q = JobQueue(r)
    q.enqueue("w1", now=T0)
    job = q.dequeue(T0)
    assert q.stats() == {"ready": 0, "delayed": 0, "processing": 1, "dead": 0}
    q.ack(job)
    assert q.stats()["processing"] == 0 and q.enqueue("w1", now=T0)


def test_jobs_survive_a_worker_crash_via_lease_expiry(r):
    q = JobQueue(r, lease_seconds=120)
    q.enqueue("w1", now=T0)
    q.dequeue(T0)                       # worker takes it, then "crashes"
    assert q.reclaim_expired(T0 + 60) == 0
    assert q.reclaim_expired(T0 + 121) == 1
    again = q.dequeue(T0 + 122)
    assert again.watch_id == "w1" and q.stats()["ready"] == 0


def test_taken_job_without_lease_is_repaired(r):
    q = JobQueue(r, lease_seconds=120)
    q.enqueue("w1", now=T0)
    r.lmove("ba:q:ready", "ba:q:processing", "RIGHT", "LEFT")  # crash before ZADD
    q.reclaim_expired(T0)                                      # assigns a lease
    assert q.reclaim_expired(T0 + 121) == 1 and q.stats()["ready"] == 1


def test_queue_state_persists_across_new_queue_objects(r):
    JobQueue(r).enqueue("w1", now=T0)
    q2 = JobQueue(r)                   # simulates a service restart (same Redis)
    assert q2.dequeue(T0).watch_id == "w1"


def test_delayed_jobs_promote_only_when_due(r):
    q = JobQueue(r)
    q.enqueue("w1", now=T0)
    j = q.dequeue(T0)
    q.reschedule(j, T0 + 100, failed=True)
    assert q.promote_due(T0 + 99) == 0 and q.promote_due(T0 + 100) == 1
    assert q.dequeue(T0 + 100).attempt == 1


# --- rate limiter -------------------------------------------------------------

def test_rate_limit_window_and_wait_time(r):
    lim = ProviderRateLimiter(r, "p", rpm=3)
    assert [lim.try_acquire(T0 + i)[0] for i in range(3)] == [True] * 3
    ok, wait = lim.try_acquire(T0 + 10)
    assert not ok and 49 < wait <= 50
    assert lim.try_acquire(T0 + 61)[0] is True      # first slot slid out


def test_pause_blocks_and_only_extends(r):
    lim = ProviderRateLimiter(r, "p", rpm=100)
    lim.pause(60, T0)
    ok, wait = lim.try_acquire(T0 + 10)
    assert not ok and 49 < wait <= 50
    lim.pause(5, T0)                                # shorter pause must not shrink it
    assert lim.paused_for(T0 + 10) > 49
    assert lim.try_acquire(T0 + 61)[0] is True


# --- worker --------------------------------------------------------------------

def test_success_acks_and_caches_then_second_job_hits_cache(r):
    p = Scripted(res(O.MATCH, breaches=(BREACH,), simulated=True))
    q, w = make_worker(r, p)
    q.enqueue("w1", now=T0)
    assert w.process_one(T0) == "done" and p.calls == 1
    q.enqueue("w1", now=T0 + 1)
    assert w.process_one(T0 + 1) == "cached" and p.calls == 1   # no provider call, no slot used
    assert q.stats() == {"ready": 0, "delayed": 0, "processing": 0, "dead": 0}


def test_scheduled_jobs_bypass_cache_read(r):
    p = Scripted(res(O.NO_MATCH))
    q, w = make_worker(r, p)
    q.enqueue("w1", kind="scheduled", now=T0)
    w.process_one(T0)
    q.enqueue("w1", kind="scheduled", now=T0 + 1)
    assert w.process_one(T0 + 1) == "done" and p.calls == 2


def test_cache_hit_does_not_consume_rate_limit_slot(r):
    p = Scripted(res(O.NO_MATCH))
    q, w = make_worker(r, p, rpm=1)
    q.enqueue("w1", now=T0); assert w.process_one(T0) == "done"
    for i in range(1, 4):
        q.enqueue("w1", now=T0 + i)
        assert w.process_one(T0 + i) == "cached"


def test_429_pauses_provider_and_defers_without_counting_failure(r):
    p = Scripted(res(O.RATE_LIMITED, retry_after_seconds=60), res(O.NO_MATCH))
    q, w = make_worker(r, p)
    q.enqueue("w1", now=T0); q.enqueue("w2", now=T0)
    assert w.process_one(T0) == "deferred" and p.calls == 1
    assert w.process_one(T0 + 1) == "deferred" and p.calls == 1   # paused: provider not called again
    assert q.stats()["delayed"] == 2 and q.stats()["dead"] == 0
    assert w.process_one(T0 + 62) == "done"                       # pause over, w1 runs
    j = [Job.loads(x) for x in r.zrange("ba:q:delayed", 0, -1)]
    assert all(x.attempt == 0 and x.deferrals >= 1 for x in j)


def test_rate_limiter_defers_when_window_full(r):
    p = Scripted(res(O.NO_MATCH))
    q, w = make_worker(r, p, rpm=1, cache=False)
    q.enqueue("w1", now=T0); q.enqueue("w2", now=T0)
    assert w.process_one(T0) == "done"
    assert w.process_one(T0 + 1) == "deferred" and p.calls == 1
    assert w.process_one(T0 + 62) == "done" and p.calls == 2


def test_transient_failure_backs_off_exponentially_then_dead_letters(r):
    p = Scripted(res(O.UNAVAILABLE))
    q, w = make_worker(r, p, cache=False, max_attempts=3)
    q.enqueue("w1", now=T0)
    t = T0
    assert w.process_one(t) == "retried"
    due1 = r.zrange("ba:q:delayed", 0, -1, withscores=True)[0][1]
    assert due1 == t + 30                                   # base * 2^0
    t = due1
    assert w.process_one(t) == "retried"
    due2 = r.zrange("ba:q:delayed", 0, -1, withscores=True)[0][1]
    assert due2 == t + 60                                   # base * 2^1
    assert w.process_one(due2) == "dead"
    rec = q.dead_records()[0]
    assert rec["reason"].startswith("max_attempts_exceeded") and rec["job"]["attempt"] == 2
    assert p.calls == 3 and q.enqueue("w1", now=due2 + 1)   # dedupe key released


def test_backoff_is_capped():
    w = Worker.__new__(Worker)
    w.backoff_base, w.backoff_max, w._jitter = 30, 900, lambda: 1.0
    assert w.backoff(1) == 37.5 and w.backoff(20) == 900


@pytest.mark.parametrize("o", [O.UNAUTHORIZED, O.FORBIDDEN, O.BAD_REQUEST, O.MALFORMED])
def test_permanent_failures_dead_letter_immediately(r, o):
    p = Scripted(res(o))
    q, w = make_worker(r, p, cache=False)
    q.enqueue("w1", now=T0)
    assert w.process_one(T0) == "dead"
    assert q.dead_records()[0]["reason"] == o.value and p.calls == 1


def test_auth_failure_pauses_provider_to_avoid_hammering(r):
    p = Scripted(res(O.UNAUTHORIZED))
    q, w = make_worker(r, p, cache=False, config_error_pause=900)
    q.enqueue("w1", now=T0); q.enqueue("w2", now=T0)
    assert w.process_one(T0) == "dead"
    assert w.process_one(T0 + 1) == "deferred" and p.calls == 1


def test_consent_required_is_dropped_not_retried(r):
    p = Scripted(res(O.CONSENT_REQUIRED))
    q, w = make_worker(r, p, cache=False)
    q.enqueue("w1", now=T0)
    assert w.process_one(T0) == "dropped" and q.stats() == {"ready": 0, "delayed": 0, "processing": 0, "dead": 0}


def test_handler_exception_is_retried_and_not_logged_with_details(r, caplog):
    p = Scripted(RuntimeError(f"boom {EMAIL}"))
    q, w = make_worker(r, p, cache=False, max_attempts=2)
    q.enqueue("w1", now=T0)
    assert w.process_one(T0) == "retried"
    assert w.process_one(T0 + 31) == "dead"
    assert "example.test" not in caplog.text and EMAIL not in str(q.dead_records())


def test_obsolete_job_is_dropped(r):
    q, w = make_worker(r, Scripted(res(O.NO_MATCH)), resolve=lambda job: None)
    q.enqueue("gone", now=T0)
    assert w.process_one(T0) == "dropped"


def test_max_deferrals_dead_letters(r):
    p = Scripted(res(O.RATE_LIMITED, retry_after_seconds=1))
    q, w = make_worker(r, p, cache=False, max_deferrals=2)
    q.enqueue("w1", now=T0)
    t, states = T0, []
    for _ in range(4):
        states.append(w.process_one(t)); t += 70
    assert states[:2] == ["deferred", "deferred"] and "dead" in states


def test_heartbeat_written_on_every_step(r):
    q, w = make_worker(r, Scripted(res(O.NO_MATCH)))
    assert w.process_one(T0) == "idle" and r.exists(HEARTBEAT_KEY)


def test_failed_scan_leaves_existing_exposures_untouched(r):
    """Worker never writes exposure state; on_result only receives results to persist."""
    seen = []
    p = Scripted(res(O.UNAVAILABLE))
    q = JobQueue(r)
    h = LookupJobHandler(lambda j: LookupRequest(j.watch_id, EMAIL, True), p, on_result=lambda j, x: seen.append(x.outcome))
    w = Worker(q, ProviderRateLimiter(r, "p", 100), h, r, jitter=lambda: 0.0)
    q.enqueue("w1", now=T0)
    assert w.process_one(T0) == "retried" and seen == [O.UNAVAILABLE] and r.keys("ba:cache:*") == []


# --- scheduler -----------------------------------------------------------------

def dt(day, hour):
    return datetime(2026, 12, day, hour, 0, tzinfo=timezone.utc)


def test_scheduler_runs_once_per_day_after_hour_and_catches_up(r):
    q = JobQueue(r)
    s = Scheduler(r, q, lambda: ["w1", "w2"], hour_utc=2)
    assert s.tick(dt(20, 1)) == 0                 # before the hour
    assert s.tick(dt(20, 5)) == 2                 # late start still runs today's slot
    assert s.tick(dt(20, 6)) == 0                 # guard: already ran
    assert JobQueue(r).stats()["ready"] == 2
    q.ack(q.dequeue()); q.ack(q.dequeue())       # jobs finished, so dedupe keys are released
    assert Scheduler(r, JobQueue(r), lambda: ["w1"], 2).tick(dt(20, 7)) == 0   # restart: guard persists
    assert s.tick(dt(21, 3)) == 2                 # next UTC day runs again


def test_scheduler_disabled_and_dedupes_with_queued_jobs(r):
    q = JobQueue(r)
    assert Scheduler(r, q, lambda: ["w1"], 2, enabled=False).tick(dt(20, 5)) == 0
    q.enqueue("w1", now=T0)
    assert Scheduler(r, q, lambda: ["w1", "w2"], 2).tick(dt(20, 5)) == 1       # w1 already queued


# --- health --------------------------------------------------------------------

def test_ready_endpoint_reports_redis_state(monkeypatch):
    import fakeredis
    from fastapi.testclient import TestClient
    from backend.app.core import config
    from backend.app.main import create_app

    monkeypatch.setenv("BREACHALERT_REDIS_URL", "redis://localhost:6379/0")
    config.get_settings.cache_clear()
    try:
        app = create_app()
        fake = fakeredis.FakeRedis(decode_responses=True)
        app.state.redis = fake
        with TestClient(app) as c:
            body = c.get("/ready").json()
            assert body["redis"] == "ok" and body["worker"] == "no_heartbeat"
            fake.set(HEARTBEAT_KEY, 1)
            assert c.get("/ready").json()["worker"] == "alive"

            class Down:
                def ping(self): raise __import__("redis").ConnectionError("down")
            app.state.redis = Down()
            resp = c.get("/ready")
            assert resp.status_code == 503 and resp.json()["redis"] == "unavailable"
    finally:
        monkeypatch.delenv("BREACHALERT_REDIS_URL")
        config.get_settings.cache_clear()


def test_ready_without_redis_configured_stays_ready(monkeypatch):
    from fastapi.testclient import TestClient
    from backend.app.core import config
    from backend.app.main import create_app

    # An empty env var overrides any local .env, so this test is independent of the dev setup.
    monkeypatch.setenv("BREACHALERT_REDIS_URL", "")
    monkeypatch.setenv("BREACHALERT_THROTTLE_BACKEND", "database")   # explicit local opt-in: no Redis needed for sign-in
    config.get_settings.cache_clear()
    try:
        with TestClient(create_app()) as c:
            body = c.get("/ready").json()
            assert body["status"] == "ready" and body["redis"] == "not_configured"
        # With the default Redis throttle and no Redis, sign-in is refused (fail closed), so the service is NOT ready.
        monkeypatch.setenv("BREACHALERT_THROTTLE_BACKEND", "redis")
        config.get_settings.cache_clear()
        with TestClient(create_app()) as c:
            r = c.get("/ready")
            assert r.status_code == 503 and "redis_url_missing_for_auth_throttle" in r.json()["problems"]
    finally:
        config.get_settings.cache_clear()


def test_runner_build_wires_mock_provider_with_cache_and_scheduler(monkeypatch):
    import fakeredis
    from backend.app.core.config import Settings
    from backend.app.jobs import runner

    monkeypatch.setattr(runner, "get_redis", lambda url: fakeredis.FakeRedis(decode_responses=True))
    s = Settings(redis_url="redis://x/0", provider_mode="mock", _env_file=None)
    worker, scheduler = runner.build(s)
    assert worker.handler._provider.simulated is True and worker.max_attempts == s.queue_max_attempts
    assert scheduler.hour_utc == s.scheduler_hour_utc


def test_scheduler_failure_does_not_stop_job_processing(r, caplog):
    from backend.app.jobs.runner import run_step

    def broken():
        raise RuntimeError("db down: secret detail")

    p = Scripted(res(O.NO_MATCH))
    q, w = make_worker(r, p)
    q.enqueue("w1", now=T0)
    sched = Scheduler(r, q, broken, hour_utc=0)
    assert run_step(w, sched) == "done" and p.calls == 1       # job still processed
    assert "secret detail" not in caplog.text                  # only the exception class is logged
    assert not r.keys("ba:sched:ran:*")                        # guard not set, so it retries next loop
