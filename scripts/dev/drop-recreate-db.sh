#!/usr/bin/env bash
set -euo pipefail

# Task 22a: One-step drop, migrate, least-privilege grants, and seed against the local compose stack.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

docker compose run --rm \
  -e ASPNETCORE_ENVIRONMENT=Local \
  -e IDENTITY_ALLOW_DESTRUCTIVE_COMMANDS=true \
  --entrypoint /bin/sh identity-migrate -eu -c '
    dotnet /app/Sankrav.Identity.Migrations.dll drop-recreate --bootstrap-local-secrets
    dotnet /app/Sankrav.Identity.Migrations.dll apply-grants
  '

echo "Database dropped, migrated, granted, and seeded cleanly."
