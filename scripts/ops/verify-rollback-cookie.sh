#!/usr/bin/env bash
# Run on a synthetic Local stack with an earlier local image of the same provider.
set -euo pipefail
cd "$(dirname "$0")/../.."
image="${1:?Pass a locally built previous Host image}"
docker image inspect "$image" >/dev/null
[[ "$(docker compose exec -T identity-host printenv ASPNETCORE_ENVIRONMENT)" == Local ]]
proxy="$(docker compose --profile https ps -q identity-https-proxy)"
if [[ -z "$proxy" ]]; then
  echo "Start Compose with --profile https before testing cookie continuity." >&2
  exit 1
fi
scratch="$(mktemp -d)"
old=""
edge=""
cleanup() {
  if [[ -n "$edge" ]]; then docker rm -f "$edge" >/dev/null 2>&1 || true; fi
  if [[ -n "$old" ]]; then docker rm -f "$old" >/dev/null 2>&1 || true; fi
  for file in override.yml Caddyfile next; do
    if [[ -e "$scratch/$file" ]]; then unlink "$scratch/$file" || true; fi
  done
  rmdir "$scratch" || true
}
trap cleanup EXIT
cat > "$scratch/override.yml" <<'YAML'
services:
  identity-host:
    image: ${COOKIE_TEST_IMAGE}
    pull_policy: never
YAML
sed -e 's/test:8443/test:8444/' -e 's/identity-host:8080/previous-issuer:8080/' infra/caddy/Caddyfile > "$scratch/Caddyfile"
old="$(COOKIE_TEST_IMAGE="$image" docker compose -f docker-compose.yml -f "$scratch/override.yml" run   --rm --no-deps --pull never -e IdentityPlatform__TrustedProxyCidrs__1=172.30.73.0/29 -d identity-host)"
for _ in $(seq 1 40); do
  if docker exec "$old" curl -fs http://127.0.0.1:8080/health/ready >/dev/null; then break; fi
  sleep 0.5
done
docker exec "$old" curl -fsS http://127.0.0.1:8080/health/ready >/dev/null
edge_network="$(docker inspect --format '{{range $k, $_ := .NetworkSettings.Networks}}{{println $k}}{{end}}' "$old" | grep '_account_edge$')"
old_ip="$(docker inspect --format "{{(index .NetworkSettings.Networks \"$edge_network\").IPAddress}}" "$old")"
[[ "$old_ip" =~ ^[0-9.]+$ ]]
sed "s/previous-issuer/$old_ip/" "$scratch/Caddyfile" > "$scratch/next"
mv "$scratch/next" "$scratch/Caddyfile"
ingress="$(docker inspect --format '{{range $k, $_ := .NetworkSettings.Networks}}{{println $k}}{{end}}' "$proxy" | grep '_ingress$')"
edge="$(docker run --rm -d --network "$ingress" --network "$edge_network" -p 127.0.0.1:8444:8444 \
  -v "$scratch/Caddyfile:/etc/caddy/Caddyfile:ro" \
  -v "$PWD/.local-certs/accounts.sankrav.test.pem:/etc/caddy/certs/accounts.sankrav.test.pem:ro" \
  -v "$PWD/.local-certs/accounts.sankrav.test-key.pem:/etc/caddy/certs/accounts.sankrav.test-key.pem:ro" \
  "$(docker inspect --format '{{.Image}}' "$proxy")")"
curl --silent --show-error --fail --retry 8 --retry-all-errors --retry-delay 1 --noproxy '*'   --resolve accounts.sankrav.test:8444:127.0.0.1 --cacert .local-certs/sankrav-local-ca.pem   https://accounts.sankrav.test:8444/health/ready >/dev/null
CHECK_ROLLBACK_COOKIE=1 uv run --with playwright python scripts/perf/account-browser.py
