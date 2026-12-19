#!/usr/bin/env bash
set -euo pipefail

# Local Docker Compose PostgreSQL entrypoint wrapper that passes env-configured passwords
# into the parameterized bootstrap-roles.sql script (never hardcoding credentials in SQL).
psql -v ON_ERROR_STOP=1 \
  --username "${POSTGRES_USER}" \
  --dbname "${POSTGRES_DB}" \
  -v deployer_password="${IDENTITY_DEPLOYER_PASSWORD:?IDENTITY_DEPLOYER_PASSWORD is required}" \
  -v host_password="${IDENTITY_HOST_PASSWORD:?IDENTITY_HOST_PASSWORD is required}" \
  -v worker_password="${IDENTITY_WORKER_PASSWORD:?IDENTITY_WORKER_PASSWORD is required}" \
  -v ops_password="${IDENTITY_OPS_PASSWORD:?IDENTITY_OPS_PASSWORD is required}" \
  -f /docker-entrypoint-initdb.d/bootstrap-roles.sql.tmpl
