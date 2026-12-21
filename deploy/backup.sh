#!/bin/sh
# Logical backup of the production Postgres to a compressed file. Usage: deploy/backup.sh [outfile]
# Run from the repo root on the Docker host. The dump contains encrypted emails and password hashes:
# store it like a secret (encrypted disk / restricted permissions) and copy it OFF the host.
set -eu
OUT="${1:-backups/breachalert-$(date -u +%Y%m%dT%H%M%SZ).sql.gz}"
mkdir -p "$(dirname "$OUT")"
umask 077
docker compose -f docker-compose.prod.yml --env-file .env.production exec -T postgres \
  pg_dump -U breachalert --no-owner --clean --if-exists breachalert | gzip > "$OUT"
[ -s "$OUT" ] || { echo "backup is empty: failed" >&2; rm -f "$OUT"; exit 1; }
echo "wrote $OUT"
