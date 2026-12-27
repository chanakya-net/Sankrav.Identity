#!/usr/bin/env bash
set -euo pipefail
version=${1:?Supply the stable version}
out=${2:?Supply an empty output directory}
for name in Client AspNetCore; do
  dotnet test --project "src/backend/tests/sankrav-identity/unit/Sankrav.Identity.$name.Unit.Tests" \
    --configuration Release -p:Version="$version"
done
for name in Contracts Client AspNetCore; do
  dotnet pack "src/backend/shared/Sankrav.Identity.$name" -c Release --no-build -p:Version="$version" -o "$out"
done
