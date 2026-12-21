# Deployment

BreachAlert ships as five containers behind one proxy: **api**, **worker** (queue, scheduler, maintenance), **web** (Next.js),
**postgres**, **redis**, plus a one-shot **migrate** job. Only the proxy publishes a port. Nothing here needs a paid service.

## Run it
```
cp .env.production.example .env.production      # fill EVERY value; it is git-ignored
docker compose -f docker-compose.prod.yml --env-file .env.production up -d --build
```
- `migrate` runs `alembic upgrade head` before api/worker start (they wait for it to succeed).
- Health: api `/health` (container healthcheck), `/ready` (internal only: nginx does not route it; 503 lists `problems`), web `/login`.
- Containers run as non-root, read-only filesystems, all capabilities dropped, `no-new-privileges`.
- The compose project is named `breachalert-prod` so it can never touch the dev `docker-compose.yml` Redis.
- Staging/demo: set `BREACHALERT_ENV=staging` with the mock email provider. Verification/reset tokens are then **echoed in
  API responses and the UI** (so a demo works without email). **Never put real people's data in such an instance.**

## Production readiness gate (`/ready` must be 200)
Production (`BREACHALERT_ENV=production`) refuses to report ready with: mock email, non-Redis throttling, a non-HTTPS or localhost
`FRONTEND_URL`, an invalid/placeholder sender, Brevo without a key or without the recorded link-tracking decision, or Stripe with an
invalid/live key. A free-only launch with `BILLING_PROVIDER=mock` is allowed (warning `billing_mock_in_production`; nobody can upgrade).

## TLS and the proxy
`deploy/nginx.conf` speaks HTTP on 8080 and **overwrites** `X-Forwarded-For` (the API trusts exactly one hop). Terminate TLS in front of it
and keep it that way; the API sets HSTS and `__Host-` Secure cookies in production, which only work over HTTPS. The nginx log format
records the path only: tokens in `?token=` never reach logs (verified, see `deployment-proxy.md`). Any CDN/LB in front must do the same.

## Free options (what I know; **none were exercised by this project: verify current terms yourself**)
| Need | Option | Caveat |
|---|---|---|
| Host the stack | Any machine with Docker (your own PC, a spare Raspberry Pi), or a free-tier VM such as Oracle Cloud "Always Free" | free VMs often need a card for identity checks; availability varies |
| HTTPS without buying a domain | Cloudflare Tunnel "quick tunnel" (`cloudflared tunnel --url http://localhost:8080`) gives a random `trycloudflare.com` HTTPS URL | URL changes on restart: fine for demos, not for production emails; set `FRONTEND_URL` to it |
| Free domain/TLS later | A free subdomain service + Let's Encrypt via Caddy | you must own/control the DNS name; none purchased here |
| PaaS | Render / Railway / Fly.io have limited free or trial tiers | free workers/DBs are time-limited or sleep; the worker needs to run continuously |
| Email | Brevo free plan (kept as the provider) | needs a verified sender; delivery **not verified yet** |

## Backup and restore (drilled locally)
```
sh deploy/backup.sh backups/pre-upgrade.sql.gz            # pg_dump | gzip, mode 0600, refuses to leave an empty file
docker compose -f docker-compose.prod.yml --env-file .env.production stop api worker
sh deploy/restore.sh backups/pre-upgrade.sql.gz --yes     # DESTRUCTIVE, single transaction, needs --yes
docker compose -f docker-compose.prod.yml --env-file .env.production start api worker
```
Drill result: seeded account -> backup -> account deleted (login 401) -> restore -> login 200. Dumps hold encrypted emails and
password hashes: keep them off the host, encrypted, and test a restore on a schedule. `backups/` is git-ignored.

## Backups and operations
- Postgres: schedule `pg_dump` (volume `pg-data`). Redis holds the job queue and throttle counters (AOF on; loss = queued jobs/limits reset, not user data).
- Rotate `HMAC_KEY`/`ENCRYPTION_KEY` only with a migration plan: they protect stored email addresses and every digest.
- Proxy: after recreating `api`/`web`, nginx re-resolves names within 10 s (runtime resolver); the proxy publishes on `127.0.0.1` unless `BIND_ADDR` is set.
- Watch `/ready` `problems`, `redis_persistence`, `worker` (`alive`), and the logs for `maintenance step failed`.
