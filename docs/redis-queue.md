# Redis cache, job queue and scheduler (Milestone 7)

Redis is required for these features. There is no in-memory fallback: if `BREACHALERT_REDIS_URL` is unset, the worker refuses to start and `/ready` reports `redis: not_configured`.

## 1. Install Docker Desktop (Windows 11 Home)

Docker was not installed when this milestone was built; WSL was not installed either. Virtualization was already active. Steps, in order:

1. **Install WSL2** (PowerShell as Administrator): `wsl --install`, then **reboot**.
2. **Install Docker Desktop:** `winget install -e --id Docker.DockerDesktop` (or download from docker.com/products/docker-desktop). Reboot if asked.
3. Start Docker Desktop, accept the terms, and keep **Settings → General → Use the WSL 2 based engine** ticked.
4. Verify in a new terminal: `docker version` and `docker compose version` both print a client and a server.
5. If WSL install says virtualization is disabled, enable "Intel VT-x / AMD-V (SVM)" in BIOS/UEFI.

## 2. Start Redis

```powershell
cd breachalert-data-breach-monitoring
copy .env.example .env      # then edit .env (never commit it)
# set REDIS_PASSWORD=<random>  and  BREACHALERT_REDIS_URL=redis://:<same password>@127.0.0.1:6379/0
docker compose up -d redis
docker compose ps           # STATUS should become "healthy"
docker compose exec redis redis-cli ping    # PONG
```

Redis listens on `127.0.0.1:6379` only, requires the password, uses append-only persistence (`appendfsync everysec`) on the `redis-data` volume, and `noeviction` so queued jobs are never silently dropped. `docker compose restart redis` or a reboot keeps the queue. `docker compose down -v` deletes it.

Use `127.0.0.1`, not `localhost`, in the Redis URLs. On Windows `localhost` tries IPv6 first, and Redis is bound to IPv4 only, so every new connection waits about 2 s (measured: 2.05 s vs 0.002 s).

## 3. Run

```powershell
pip install -r requirements.txt -r requirements-dev.txt
python -m backend.app.jobs.runner            # worker + scheduler (Ctrl+C finishes the current job)
uvicorn backend.app.main:create_app --factory --no-proxy-headers  # API; GET /ready shows redis + worker heartbeat
```

Offline tests (fakeredis) and real-Redis tests:

```powershell
python -m pytest -q backend/tests/jobs
$env:BREACHALERT_TEST_REDIS_URL = "redis://:<password>@127.0.0.1:6379/15"   # DB 15 is FLUSHED
python -m pytest -q backend/tests/jobs     # now the [real] variants run too
```

## 4. Design

| Part | Behaviour |
|---|---|
| Cache (`jobs/cache.py`) | Key `ba:cache:lookup:{provider}:{sim\|real}:{HMAC digest}`; no email in keys or values. Only `match`/`no_match` are cached, never failures. Simulated and real results never share keys. TTL `BREACHALERT_CACHE_TTL_SECONDS` (default 1 h, keep it below the scan interval). Scheduled scans bypass cache reads so daily scans see fresh data |
| Queue (`jobs/job_queue.py`) | Lists/zsets `ba:q:*`. Payloads hold opaque ids only. At-least-once: a job taken by a worker gets a lease (`QUEUE_LEASE_SECONDS`); if the worker dies, the lease expires and the job returns to `ready`. One queued job per watch (dedupe). Handlers must be idempotent (exposure key `(watch_id, breach_name)` is) |
| Rate limit (`jobs/rate_limit.py`) | Sliding 60 s window, `BREACHALERT_PROVIDER_RPM` slots, shared across all workers. A 429 sets a provider-wide pause for `Retry-After`. Cache hits take no slot |
| Retries (`jobs/worker.py`) | `unavailable`/`timeout`/`upstream_error`/handler exception: exponential backoff 30 s, 60 s, 120 s… capped at 900 s with up to 25% jitter, dead-letter after `QUEUE_MAX_ATTEMPTS` (5). `rate_limited`: deferred, not counted as a failure, dead-letter after `QUEUE_MAX_DEFERRALS`. `unauthorized`/`forbidden`: dead-letter and pause the provider 15 min. `bad_request`/`malformed`: dead-letter. `consent_required`: dropped. Failures never change stored exposures |
| Scheduler (`jobs/scheduler.py`) | After `SCHEDULER_HOUR_UTC` each UTC day, enqueue every verified watch on the Family plan (Free is manual-only). Redis guard `ba:sched:ran:<date>` prevents double runs across restarts/instances; a restart after the hour still runs today's batch |
| Health | `GET /ready`: `redis` ok/unavailable/not_configured (503 if unavailable), `worker` alive/no_heartbeat (informational). Worker heartbeat key `ba:worker:heartbeat` (60 s TTL). Compose healthcheck: `redis-cli ping` |

Inspect dead letters: `docker compose exec redis redis-cli -a $REDIS_PASSWORD lrange ba:q:dead 0 10` (records hold job ids and a reason, never an email).

## 5. Known limits
- Per-user HIBP consent is not stored yet, so the DB resolver passes `consent_to_share_email=False`: with `PROVIDER_MODE=hibp` jobs are dropped as `consent_required` until consent storage exists. Mock mode is unaffected.
- `on_result` persistence (writing scans/exposures/notifications) is a hook, not wired to the DB. That belongs with Milestone 8.
- `BREACHALERT_PROVIDER_RPM` defaults to a conservative 10; set it to your plan's real RPM.
- API routes do not enqueue scans yet (still the M3 in-memory path).
