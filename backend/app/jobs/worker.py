"""Worker: one `process_one()` step = maintain queue, rate-limit, run, then decide.

Decisions per LookupOutcome:
  match / no_match            ack
  rate_limited                pause provider for Retry-After, defer (not counted as a failure)
  unavailable/timeout/upstream_error   retry with exponential backoff + jitter, bounded attempts
  unauthorized/forbidden      dead-letter, and pause the provider (config problem; don't hammer)
  bad_request/malformed       dead-letter (retrying cannot help)
  consent_required            drop (user has not opted in); never retried
A handler exception is treated as transient and counted. Nothing here ever touches
stored exposures, so a failed scan cannot clear existing state.
"""

from __future__ import annotations

import logging
import random
import time
from typing import Callable, Optional

from backend.app.jobs.job_queue import Job, JobQueue
from backend.app.jobs.handler import JobHandler
from backend.app.jobs.rate_limit import ProviderRateLimiter
from backend.app.providers.base import LookupOutcome as O

log = logging.getLogger("breachalert.jobs")

HEARTBEAT_KEY = "ba:worker:heartbeat"
TRANSIENT = {O.UNAVAILABLE, O.TIMEOUT, O.UPSTREAM_ERROR}
PERMANENT = {O.BAD_REQUEST, O.MALFORMED}
CONFIG_ERRORS = {O.UNAUTHORIZED, O.FORBIDDEN}


class Worker:
    def __init__(
        self,
        queue: JobQueue,
        limiter: ProviderRateLimiter,
        handler: JobHandler,
        client,
        *,
        max_attempts: int = 5,
        max_deferrals: int = 50,
        backoff_base: int = 30,
        backoff_max: int = 900,
        config_error_pause: int = 900,
        jitter: Callable[[], float] = random.random,
    ) -> None:
        self.q, self.limiter, self.handler, self._r = queue, limiter, handler, client
        self.max_attempts, self.max_deferrals = max_attempts, max_deferrals
        self.backoff_base, self.backoff_max = backoff_base, backoff_max
        self.config_error_pause = config_error_pause
        self._jitter = jitter

    def backoff(self, attempt: int) -> float:
        """attempt = failures including this one (>=1). Exponential, capped, +0-25% jitter."""
        base = min(self.backoff_max, self.backoff_base * (2 ** (attempt - 1)))
        return min(self.backoff_max, base * (1 + 0.25 * self._jitter()))

    def heartbeat(self, now: float, ttl: int = 60) -> None:
        self._r.set(HEARTBEAT_KEY, now, ex=ttl)

    def process_one(self, now: Optional[float] = None) -> str:
        """Returns: idle | done | cached | dropped | deferred | retried | dead"""
        now = time.time() if now is None else now
        self.heartbeat(now)
        self.q.reclaim_expired(now)
        self.q.promote_due(now)

        job = self.q.dequeue(now)
        if job is None:
            return "idle"

        # Cache hits never consume a rate-limit slot.
        try:
            cached = self.handler.peek_cache(job)
        except Exception as exc:  # cache problems must not block scanning
            log.warning("cache peek failed job=%s err=%s", job.id, type(exc).__name__)
            cached = None
        if cached is not None:
            self.q.ack(job)
            log.info("job=%s watch=%s cached outcome=%s", job.id, job.watch_id, cached.outcome.value)
            return "cached"

        allowed, wait = self.limiter.try_acquire(now)
        if not allowed:
            return self._defer(job, now, wait)

        try:
            result = self.handler.run(job)
        except Exception as exc:  # transient by assumption; only the class name is logged
            log.error("job=%s watch=%s handler error=%s", job.id, job.watch_id, type(exc).__name__)
            return self._retry(job, now, f"handler_error:{type(exc).__name__}")

        if result is None:
            self.q.ack(job)
            return "dropped"
        outcome = result.outcome
        log.info("job=%s watch=%s outcome=%s attempt=%d", job.id, job.watch_id, outcome.value, job.attempt)

        if outcome.is_success:
            self.q.ack(job)
            return "done"
        if outcome is O.RATE_LIMITED:
            wait = float(result.retry_after_seconds or 60)
            self.limiter.pause(wait, now)
            return self._defer(job, now, wait)
        if outcome in TRANSIENT:
            return self._retry(job, now, outcome.value)
        if outcome is O.CONSENT_REQUIRED:
            self.q.ack(job)
            return "dropped"
        if outcome in CONFIG_ERRORS:
            self.limiter.pause(self.config_error_pause, now)
        self.q.dead_letter(job, outcome.value, now)
        return "dead"

    def _defer(self, job: Job, now: float, wait: float) -> str:
        if job.deferrals + 1 > self.max_deferrals:
            self.q.dead_letter(job, "max_deferrals_exceeded", now)
            return "dead"
        self.q.reschedule(job, now + max(wait, 1.0), deferred=True)
        return "deferred"

    def _retry(self, job: Job, now: float, reason: str) -> str:
        failures = job.attempt + 1
        if failures >= self.max_attempts:
            self.q.dead_letter(job, f"max_attempts_exceeded:{reason}", now)
            return "dead"
        self.q.reschedule(job, now + self.backoff(failures), failed=True)
        return "retried"
