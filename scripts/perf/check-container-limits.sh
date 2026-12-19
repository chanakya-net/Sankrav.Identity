#!/usr/bin/env bash
set -euo pipefail

# PM7: Verify container memory limits stay within Stage 2 budgets (Host <= 256m, Worker <= 128m).
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
COMPOSE="${REPO_ROOT}/docker-compose.yml"

HOST_LIMIT="$(awk '/^  identity-host:/{f=1} f && /mem_limit:/{print $2; exit}' "${COMPOSE}")"
WORKER_LIMIT="$(awk '/^  identity-worker:/{f=1} f && /mem_limit:/{print $2; exit}' "${COMPOSE}")"

echo "Compose memory limits: host=${HOST_LIMIT}, worker=${WORKER_LIMIT}"

if [ "${HOST_LIMIT}" != "256m" ]; then
  echo "ERROR: Expected identity-host mem_limit=256m, found ${HOST_LIMIT}" >&2
  exit 1
fi

if [ "${WORKER_LIMIT}" != "128m" ]; then
  echo "ERROR: Expected identity-worker mem_limit=128m, found ${WORKER_LIMIT}" >&2
  exit 1
fi

echo "Container memory limit check PASSED."
