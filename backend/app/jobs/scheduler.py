"""Daily scheduler: enqueue scans for Family-plan verified watches.

Free plan is manual-only (interpretation recorded in the plan, OQ-01). A Redis guard
key per UTC day prevents double-enqueue across restarts or several instances; the
queue's per-watch dedupe makes a half-finished run safe to repeat. After a restart
past the scheduled hour, today's run still happens (catch-up).
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Callable, Iterable, Optional

from backend.app.jobs.job_queue import JobQueue

log = logging.getLogger("breachalert.jobs")


class Scheduler:
    def __init__(self, client, queue: JobQueue, eligible_watch_ids: Callable[[], Iterable[str]],
                 hour_utc: int = 2, enabled: bool = True) -> None:
        self._r, self.q, self._eligible = client, queue, eligible_watch_ids
        self.hour_utc, self.enabled = hour_utc, enabled

    def tick(self, now: Optional[datetime] = None) -> int:
        """Returns the number of jobs enqueued by this tick (0 if not due / already ran)."""
        if not self.enabled:
            return 0
        now = now or datetime.now(timezone.utc)
        if now.hour < self.hour_utc:
            return 0
        guard = f"ba:sched:ran:{now.date().isoformat()}"
        if self._r.exists(guard):
            return 0
        count = 0
        for wid in self._eligible():
            if self.q.enqueue(wid, kind="scheduled", now=now.timestamp()):
                count += 1
        # Set after enqueueing: a crash midway just reruns, and dedupe skips queued watches.
        self._r.set(guard, count, ex=2 * 24 * 3600)
        log.info("scheduler enqueued %d scheduled scans for %s", count, now.date().isoformat())
        return count
