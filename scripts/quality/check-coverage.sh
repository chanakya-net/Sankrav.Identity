#!/usr/bin/env bash
set -euo pipefail

# Enforce >= 90% line coverage across all handwritten Sankrav.Identity production assemblies.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
python3 "${REPO_ROOT}/scripts/quality/check-coverage.py" "$@"
