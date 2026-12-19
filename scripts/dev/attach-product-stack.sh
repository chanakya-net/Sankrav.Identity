#!/usr/bin/env bash
set -euo pipefail

# Task 15: Opt-in companion command to run Identity standalone, with Garage only (Retail stopped),
# or with Retail only (Garage stopped). Verifies mode-specific OIDC client registrations exist.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODE="${1:-standalone}"

verify_client() {
  local client_id="$1"
  local pg_container
  pg_container="$(docker compose -f "${REPO_ROOT}/docker-compose.yml" ps -q identity-postgres)"
  local found
  found="$(docker exec "${pg_container}" psql -U identity_host_runtime -d sankrav_identity -tA -c \
    "SELECT \"ClientId\" FROM public.\"OpenIddictApplications\" WHERE \"ClientId\" = '${client_id}'")"
  if [ "${found}" != "${client_id}" ]; then
    echo "ERROR: Expected seeded client '${client_id}' not found." >&2
    exit 1
  fi
  echo "  Verified seeded OIDC client: ${client_id}"
}

case "${MODE}" in
  standalone)
    docker compose -f "${REPO_ROOT}/docker-compose.yml" up -d --build --wait
    verify_client "stub-web"
    verify_client "stub-native"
    echo "Identity standalone ready at http://127.0.0.1:5100 (no product services running)."
    ;;
  garage)
    docker compose -f "${REPO_ROOT}/docker-compose.yml" up -d --build --wait
    verify_client "garage-web-local"
    verify_client "garage-native-local"
    echo "Identity ready for Garage (Retail stopped). Discovery: http://127.0.0.1:5100/.well-known/openid-configuration"
    ;;
  retail)
    docker compose -f "${REPO_ROOT}/docker-compose.yml" up -d --build --wait
    verify_client "retail-web-local"
    verify_client "retail-native-local"
    echo "Identity ready for Retail (Garage stopped). Discovery: http://127.0.0.1:5100/.well-known/openid-configuration"
    ;;
  stop)
    docker compose -f "${REPO_ROOT}/docker-compose.yml" down
    ;;
  *)
    echo "Usage: $0 [standalone|garage|retail|stop]" >&2
    exit 2
    ;;
esac
