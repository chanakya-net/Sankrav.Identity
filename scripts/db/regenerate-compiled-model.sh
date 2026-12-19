#!/usr/bin/env bash
set -euo pipefail

# Regenerate the EF Core compiled runtime model whenever IdentityDbContext mappings or EF/Npgsql packages change.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

dotnet ef dbcontext optimize \
  --context IdentityDbContext \
  --project src/backend/sankrav-identity/Sankrav.Identity.Infrastructure/Sankrav.Identity.Infrastructure.csproj \
  --startup-project src/backend/sankrav-identity/Sankrav.Identity.Migrations/Sankrav.Identity.Migrations.csproj \
  --namespace Sankrav.Identity.Infrastructure.Persistence.Generated.CompiledModel \
  --output-dir Persistence/Generated/CompiledModel
