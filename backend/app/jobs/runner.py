"""Process entry point:  python -m backend.app.jobs.runner

Runs the scheduler tick + worker loop. SIGINT/SIGTERM finish the current job, then exit.
Redis outages are survived: jobs live in Redis, the loop just waits and retries.
"""

from __future__ import annotations

import logging
import signal
import time

import redis

from backend.app.core.config import get_settings
from backend.app.core.logging import configure_logging
from backend.app.jobs.cache import LookupCache
from backend.app.jobs.handler import LookupJobHandler
from backend.app.jobs.job_queue import JobQueue
from backend.app.jobs.rate_limit import ProviderRateLimiter
from backend.app.jobs.redis_client import get_redis
from backend.app.jobs.scheduler import Scheduler
from backend.app.jobs.worker import Worker
from backend.app.providers import get_provider
from backend.app.services.scan_results import db_on_result
from backend.app.services.scan_jobs import db_eligible_watch_ids, db_resolve_request

log = logging.getLogger("breachalert.jobs")


def build(settings=None):
    s = settings or get_settings()
    r = get_redis(s.redis_url)
    provider = get_provider(s.provider_mode)
    queue = JobQueue(r, s.queue_lease_seconds)
    handler = LookupJobHandler(
        db_resolve_request, provider,
        cache=LookupCache(r, s.cache_ttl_seconds),
        on_result=db_on_result,
    )
    worker = Worker(
        queue, ProviderRateLimiter(r, provider.name, s.provider_rpm), handler, r,
        max_attempts=s.queue_max_attempts, max_deferrals=s.queue_max_deferrals,
        backoff_base=s.queue_backoff_base_seconds, backoff_max=s.queue_backoff_max_seconds,
        config_error_pause=s.config_error_pause_seconds,
    )
    scheduler = Scheduler(r, queue, db_eligible_watch_ids, s.scheduler_hour_utc, s.scheduler_enabled)
    return worker, scheduler


def make_dispatcher(settings, senders=None):
    """Callable that delivers due notifications, throttled to one DB poll per 5 s."""
    from backend.app.db.session import get_session_factory
    from backend.app.notifications.outbox import dispatch_due
    from backend.app.notifications.senders import build_senders

    senders = senders or build_senders(settings)
    last = {"t": 0.0}

    def dispatch() -> None:
        if time.monotonic() - last["t"] < 5:
            return
        last["t"] = time.monotonic()
        db = get_session_factory()()
        try:
            dispatch_due(db, senders, max_attempts=settings.notify_max_attempts,
                         backoff_base=settings.notify_backoff_base_seconds,
                         backoff_max=settings.notify_backoff_max_seconds, claim_seconds=settings.notify_claim_seconds)
        finally:
            db.close()

    return dispatch


def run_step(worker, scheduler, dispatch=None, maintenance=None) -> str:
    """One loop iteration. A scheduler failure (e.g. database down) is logged by class name
    and must not stop job processing; Redis errors propagate so main() can back off."""
    try:
        scheduler.tick()
    except redis.RedisError:
        raise
    except Exception as exc:
        log.error("scheduler tick failed (%s); will retry next iteration", type(exc).__name__)
    if dispatch is not None:
        try:
            dispatch()
        except Exception as exc:  # notification trouble must not stop scanning
            log.error("notification dispatch failed (%s)", type(exc).__name__)
    if maintenance is not None:
        try:
            maintenance()
        except redis.RedisError:
            raise
        except Exception as exc:  # housekeeping must never stop scanning
            log.error("maintenance step failed (%s)", type(exc).__name__)
    return worker.process_one()


def main() -> None:
    from backend.app.core.env import load_env

    load_env()
    get_settings.cache_clear()
    s = get_settings()
    configure_logging(s.log_level)
    worker, scheduler = build(s)
    dispatch = make_dispatcher(s)
    from backend.app.services.maintenance import make_maintenance
    maintenance = make_maintenance(s, get_redis(s.redis_url))
    stop = {"flag": False}
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.update(flag=True))
    log.info("worker started provider=%s rpm=%d", s.provider_mode, s.provider_rpm)
    while not stop["flag"]:
        try:
            state = run_step(worker, scheduler, dispatch, maintenance)
        except redis.RedisError as exc:
            log.error("redis unavailable (%s); retrying in 5s", type(exc).__name__)
            time.sleep(5)
            continue
        if state in ("idle", "deferred"):
            time.sleep(1)
    log.info("worker stopped")


if __name__ == "__main__":
    main()
