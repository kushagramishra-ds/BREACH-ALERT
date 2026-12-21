#!/bin/sh
# Restore a backup made by backup.sh into the production Postgres. DESTRUCTIVE: replaces current data.
# Usage: deploy/restore.sh backups/FILE.sql.gz --yes     (stop api and worker first: docker compose ... stop api worker)
set -eu
[ "${2:-}" = "--yes" ] || { echo "refusing: add --yes to confirm that current data will be replaced" >&2; exit 2; }
[ -s "$1" ] || { echo "no such backup: $1" >&2; exit 2; }
gunzip -c "$1" | docker compose -f docker-compose.prod.yml --env-file .env.production exec -T postgres \
  psql -U breachalert -d breachalert -v ON_ERROR_STOP=1 --single-transaction -q
echo "restored $1 (restart api and worker; sessions and users are exactly as of the backup)"
