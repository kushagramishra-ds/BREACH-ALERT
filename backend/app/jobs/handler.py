"""Scan job handler: cache -> provider, never touching the rate limiter on cache hits."""

from __future__ import annotations

import logging
from typing import Callable, Optional, Protocol

from backend.app.jobs.cache import LookupCache
from backend.app.jobs.job_queue import Job
from backend.app.providers.base import BreachProvider, LookupRequest, LookupResult

log = logging.getLogger("breachalert.jobs")


class JobHandler(Protocol):
    def peek_cache(self, job: Job) -> Optional[LookupResult]:
        """Return a fresh cached result (no provider call, no rate-limit slot) or None."""

    def run(self, job: Job) -> Optional[LookupResult]:
        """Perform the provider lookup. None means the job is obsolete (e.g. watch deleted)."""


class LookupJobHandler:
    """resolve_request(job) -> LookupRequest | None   (None: watch gone/unverified -> drop job)
    on_result(job, result)                             persist exposures/scan record (idempotent)"""

    def __init__(
        self,
        resolve_request: Callable[[Job], Optional[LookupRequest]],
        provider: BreachProvider,
        cache: Optional[LookupCache] = None,
        on_result: Optional[Callable[[Job, LookupResult], None]] = None,
    ) -> None:
        self._resolve = resolve_request
        self._provider = provider
        self._cache = cache
        self._on_result = on_result

    def _sim(self) -> bool:
        return bool(getattr(self._provider, "simulated", False))

    def peek_cache(self, job: Job) -> Optional[LookupResult]:
        if self._cache is None or job.kind == "scheduled":  # scheduled scans must see fresh data
            return None
        req = self._resolve(job)
        if req is None:
            return None
        hit = self._cache.get(self._provider.name, self._sim(), req.email)
        if hit is not None and self._on_result:
            self._on_result(job, hit)
        return hit

    def run(self, job: Job) -> Optional[LookupResult]:
        req = self._resolve(job)
        if req is None:
            return None
        result = self._provider.lookup(req)
        if self._cache is not None:
            self._cache.put(req.email, result, self._sim())  # ignores failures
        if self._on_result:
            self._on_result(job, result)
        return result
