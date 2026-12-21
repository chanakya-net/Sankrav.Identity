#!/usr/bin/env bash
set -euo pipefail

# Destructive local reset. Recreate the schema, apply least-privilege grants and initialize only the platform.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

docker compose run --rm \
  -e ASPNETCORE_ENVIRONMENT=Local \
  -e IDENTITY_ALLOW_DESTRUCTIVE_COMMANDS=true \
  --entrypoint /bin/sh identity-migrate -eu -c '
    dotnet /app/Sankrav.Identity.Migrations.dll drop-recreate --bootstrap-local-secrets
  '

echo "Identity database recreated with platform prerequisites and no registered applications or test fixtures."
