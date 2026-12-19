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

cd "$REPO_ROOT"
case "$MODE" in
  standalone|garage|retail) ;;
  stop)
    docker compose --profile https down
    exit 0
    ;;
  *)
    echo "Usage: $0 [standalone|garage|retail|stop]" >&2
    exit 2
    ;;
esac

if [[ ! -s .local-certs/accounts.sankrav.test.pem ]]; then
  bash scripts/dev/setup-local-https.sh
fi
docker compose --profile https up -d --build --wait
if [[ "$MODE" == standalone ]]; then
  verify_client stub-web
  verify_client stub-native
  exit 0
fi

# A product-side stub is isolated from PostgreSQL and secrets. Never stop a user's running products.
other=garage
[[ "$MODE" == garage ]] && other=retail
if docker ps --filter "label=sankrav.identity.stub=$other" -q | grep -q .; then
  echo "The $other companion stub is still running." >&2
  exit 1
fi
verify_client "$MODE-web-local"
verify_client "$MODE-native-local"
edge=$(docker compose --profile https ps -q identity-https-proxy)
network=$(docker inspect --format '{{range $name, $_ := .NetworkSettings.Networks}}{{println $name}}{{end}}' "$edge" | grep '_clients$')
docker run --rm --network "$network" --label "sankrav.identity.stub=$MODE" \
    -v "$REPO_ROOT/.local-certs/sankrav-local-ca.pem:/ca.pem:ro" -e PRODUCT="$MODE" -i python:3.13-alpine python - <<'PYTHON'
import json, os, ssl, urllib.request
base = "https://accounts.sankrav.test:8443"
issuer = "https://accounts.sankrav.test:8443"
for kind in ("web", "native"):
    with urllib.request.urlopen(base + "/.well-known/openid-configuration", timeout=5, context=ssl.create_default_context(cafile="/ca.pem")) as response:
        metadata = json.load(response)
    if metadata["issuer"] != issuer or metadata["jwks_uri"] != issuer + "/.well-known/jwks":
        raise SystemExit("Unexpected issuer metadata")
    with urllib.request.urlopen(metadata["jwks_uri"], timeout=5, context=ssl.create_default_context(cafile="/ca.pem")) as response:
        if not json.load(response)["keys"]:
            raise SystemExit("Issuer has no published keys")
    print(os.environ["PRODUCT"] + "-" + kind + "-local: discovery OK")
PYTHON
