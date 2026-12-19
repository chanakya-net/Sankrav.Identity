#!/usr/bin/env bash
set -euo pipefail
sql="${1:?Provide an idempotent EF SQL script}"
scratch="script_check_${RANDOM}_$$"
pg() { docker compose exec -T identity-postgres "$@"; }
pg createdb -U postgres -O identity_deployer "$scratch"
trap 'pg dropdb -U postgres "$scratch"' EXIT
for pass in 1 2; do
    pg psql -Xq -v ON_ERROR_STOP=1 -U identity_deployer -d "$scratch" < "$sql"
done
pg psql -Xq -v ON_ERROR_STOP=1 -U identity_deployer -d "$scratch" < scripts/db/post-migration-grants.sql
pg psql -Xq -v ON_ERROR_STOP=1 -U identity_worker_runtime -d "$scratch" -c 'SELECT 1 FROM account_sms_budget'
