"""Reliable, restart-safe job queue on Redis (at-least-once delivery).

Structures (all under `ba:q:`):
  ready       LIST  payloads waiting to run
  delayed     ZSET  payload -> run_at epoch (retries, rate-limit deferrals)
  processing  LIST  payloads a worker has taken
  leases      ZSET  payload -> lease expiry; expired leases are returned to `ready`
  dead        LIST  dead-letter records {job, reason, at} (capped)
  pending:<watch_id>  dedupe key: at most one queued/running job per watch

Payloads carry only opaque ids (never an email address). Redis runs with AOF, so
queued jobs survive restarts; a worker that dies mid-job loses nothing, since the
lease expires and the job is re-queued. Handlers must therefore be idempotent
(the exposure key (watch_id, breach_name) already is).
"""

from __future__ import annotations

import json
import secrets
import time
from dataclasses import asdict, dataclass, replace
from typing import Optional

import redis

READY, DELAYED, PROCESSING, LEASES, DEAD = (f"ba:q:{n}" for n in ("ready", "delayed", "processing", "leases", "dead"))
PENDING_TTL_SECONDS = 7 * 24 * 3600
DEAD_MAX = 1000


def _pending_key(watch_id: str) -> str:
    return f"ba:q:pending:{watch_id}"


@dataclass(frozen=True)
class Job:
    id: str
    watch_id: str
    kind: str = "manual"  # manual | scheduled
    attempt: int = 0      # failed attempts so far
    deferrals: int = 0    # times deferred by rate limiting / pause
    enqueued_at: float = 0.0

    def dumps(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)

    @staticmethod
    def loads(raw: str) -> "Job":
        return Job(**json.loads(raw))


class JobQueue:
    def __init__(self, client, lease_seconds: int = 120) -> None:
        self._r = client
        self._lease = lease_seconds

    # -- producing -----------------------------------------------------------
    def enqueue(self, watch_id: str, kind: str = "manual", now: Optional[float] = None) -> Optional[Job]:
        """Queue a scan. Returns None if this watch already has a queued/running job."""
        now = time.time() if now is None else now
        job = Job(id=secrets.token_hex(8), watch_id=watch_id, kind=kind, enqueued_at=now)
        key = _pending_key(watch_id)
        with self._r.pipeline() as pipe:
            try:
                pipe.watch(key)
                if pipe.exists(key):
                    pipe.unwatch()
                    return None
                pipe.multi()  # dedupe marker and queue push commit together
                pipe.set(key, job.id, ex=PENDING_TTL_SECONDS)
                pipe.lpush(READY, job.dumps())
                pipe.execute()
                return job
            except redis.WatchError:
                return None

    # -- consuming -----------------------------------------------------------
    def dequeue(self, now: Optional[float] = None) -> Optional[Job]:
        now = time.time() if now is None else now
        raw = self._r.lmove(READY, PROCESSING, "RIGHT", "LEFT")
        if raw is None:
            return None
        # Crash between these two calls is covered by reclaim_expired().
        self._r.zadd(LEASES, {raw: now + self._lease})
        return Job.loads(raw)

    def ack(self, job: Job) -> None:
        """Job finished (or intentionally dropped): remove everywhere."""
        raw = job.dumps()
        with self._r.pipeline() as pipe:
            pipe.lrem(PROCESSING, 1, raw)
            pipe.zrem(LEASES, raw)
            pipe.delete(_pending_key(job.watch_id))
            pipe.execute()

    def reschedule(self, job: Job, run_at: float, *, failed: bool = False, deferred: bool = False) -> Job:
        """Move a taken job back to `delayed`, updating counters atomically."""
        new = replace(job, attempt=job.attempt + int(failed), deferrals=job.deferrals + int(deferred))
        with self._r.pipeline() as pipe:
            pipe.lrem(PROCESSING, 1, job.dumps())
            pipe.zrem(LEASES, job.dumps())
            pipe.zadd(DELAYED, {new.dumps(): run_at})
            pipe.execute()
        return new

    def dead_letter(self, job: Job, reason: str, now: Optional[float] = None) -> None:
        now = time.time() if now is None else now
        record = json.dumps({"job": asdict(job), "reason": reason, "at": now}, sort_keys=True)
        with self._r.pipeline() as pipe:
            pipe.lrem(PROCESSING, 1, job.dumps())
            pipe.zrem(LEASES, job.dumps())
            pipe.delete(_pending_key(job.watch_id))
            pipe.lpush(DEAD, record)
            pipe.ltrim(DEAD, 0, DEAD_MAX - 1)
            pipe.execute()

    # -- maintenance (safe to call from every worker) --------------------------
    def promote_due(self, now: Optional[float] = None, limit: int = 100) -> int:
        now = time.time() if now is None else now
        moved = 0
        for raw in self._r.zrangebyscore(DELAYED, "-inf", now, start=0, num=limit):
            with self._r.pipeline() as pipe:
                try:
                    pipe.watch(DELAYED)
                    if pipe.zscore(DELAYED, raw) is None:  # another worker got it
                        pipe.unwatch()
                        continue
                    pipe.multi()
                    pipe.zrem(DELAYED, raw)
                    pipe.lpush(READY, raw)
                    pipe.execute()
                    moved += 1
                except redis.WatchError:
                    continue
        return moved

    def reclaim_expired(self, now: Optional[float] = None) -> int:
        """Return jobs of crashed workers to `ready`. Also repairs jobs that were
        taken but never got a lease (crash between LMOVE and ZADD)."""
        now = time.time() if now is None else now
        reclaimed = 0
        for raw in self._r.lrange(PROCESSING, 0, -1):
            score = self._r.zscore(LEASES, raw)
            if score is None:
                self._r.zadd(LEASES, {raw: now + self._lease}, nx=True)
                continue
            if score <= now:
                with self._r.pipeline() as pipe:
                    pipe.lpush(READY, raw)  # push first: worst case is a duplicate, never a loss
                    pipe.lrem(PROCESSING, 1, raw)
                    pipe.zrem(LEASES, raw)
                    pipe.execute()
                reclaimed += 1
        return reclaimed

    # -- introspection -------------------------------------------------------
    def stats(self) -> dict[str, int]:
        return {
            "ready": self._r.llen(READY),
            "delayed": self._r.zcard(DELAYED),
            "processing": self._r.llen(PROCESSING),
            "dead": self._r.llen(DEAD),
        }

    def dead_records(self, limit: int = 50) -> list[dict]:
        return [json.loads(x) for x in self._r.lrange(DEAD, 0, limit - 1)]
