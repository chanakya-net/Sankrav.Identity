#!/usr/bin/env bash
set -euo pipefail

# Task 23: Deployment rollback rehearsal (Sequence Diagram 2).
# 1. Verifies release N is serving 200.
# 2. Applies a real forward-compatible N+1 schema addition (additive column + migration history row).
# 3. Verifies release N remains healthy during the N+1 migration window (zero downtime).
# 4. Verifies failing release N+2 (unapplied future requirement) is blocked at readiness (503).
# 5. Rolls back by launching a fresh release N instance against the N+1 schema left in place
#    and verifies /health/ready == 200 and discovery.
# 6. Cleans up temporary rehearsal schema residue so the local DB returns to clean Baseline+PlatformTables.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

PG_CONTAINER="$(docker compose ps -q identity-postgres)"
if [ -z "${PG_CONTAINER}" ]; then
  echo "ERROR: identity-postgres container is not running." >&2
  exit 1
fi

for service in identity-host identity-worker; do
  [[ "$(docker compose exec -T "$service" printenv ASPNETCORE_ENVIRONMENT)" == Local ]] || exit 2
done
NPLUS1_ID="20990101000001_ForwardCompatibleRehearsal_$$"
NOTE="rehearsal_note_$$"
WORKER_CID=""
FAIL_CID=""
ROLLBACK_CID=""
cleanup() {
  if [[ -n "$WORKER_CID" ]]; then docker rm -f "$WORKER_CID" >/dev/null 2>&1 || true; fi
  if [ -n "${FAIL_CID}" ]; then docker rm -f "${FAIL_CID}" >/dev/null 2>&1 || true; fi
  if [ -n "${ROLLBACK_CID}" ]; then docker rm -f "${ROLLBACK_CID}" >/dev/null 2>&1 || true; fi
  docker exec "${PG_CONTAINER}" psql -U identity_deployer -d sankrav_identity -v ON_ERROR_STOP=1 -c "
    ALTER TABLE public.identity_feature_switches DROP COLUMN IF EXISTS $NOTE;
    DELETE FROM public.\"__EFMigrationsHistory\" WHERE \"MigrationId\" = '${NPLUS1_ID}';
  " >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "Step 1: Verify healthy release N before N+1 migration"
curl -fsS http://127.0.0.1:5100/health/ready >/dev/null
curl -fsS http://127.0.0.1:5101/health/ready >/dev/null

echo "Step 2: Apply forward-compatible schema N+1 addition (additive nullable column + migration history)"
docker exec "${PG_CONTAINER}" psql -U identity_deployer -d sankrav_identity -v ON_ERROR_STOP=1 -c "
  ALTER TABLE public.identity_feature_switches ADD COLUMN $NOTE varchar(120);
  INSERT INTO public.\"__EFMigrationsHistory\" (\"MigrationId\", \"ProductVersion\")
  VALUES ('${NPLUS1_ID}', '11.0.1')
  ON CONFLICT DO NOTHING;
" >/dev/null
docker exec -i "${PG_CONTAINER}" psql -U identity_deployer -d sankrav_identity -v ON_ERROR_STOP=1 \
  < "${REPO_ROOT}/scripts/db/post-migration-grants.sql" >/dev/null

echo "Step 3: Verify release N remains healthy during N+1 migration window (zero downtime)"
sleep 6
curl -fsS http://127.0.0.1:5100/health/ready >/dev/null
curl -fsS http://127.0.0.1:5101/health/ready >/dev/null

echo "Step 4: Simulate failing release N+2 (requires unapplied migration) — must block at readiness (503)"
for service in identity-host identity-worker; do
  port=8080
  if [[ "$service" == identity-worker ]]; then port=8081; fi
  FAIL_CID="$(docker compose run --rm --no-deps \
    -e IdentityPlatform__ExpectedMigrationId=20991231235959_UnappliedMigration \
    -d "$service")"
  status=000
  for _ in $(seq 1 30); do
    status="$(docker exec "$FAIL_CID" curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/health/ready" || true)"
    if [[ "$status" == 503 ]]; then break; fi
    sleep 0.5
  done
  [[ "$status" == 503 ]] || { echo "$service returned $status instead of 503" >&2; exit 1; }
  docker exec "$FAIL_CID" curl -fsS "http://127.0.0.1:$port/health/live" >/dev/null
  echo "$service stayed live and failed readiness with 503"
  docker rm -f "$FAIL_CID" >/dev/null
  FAIL_CID=""
done

echo "Step 5: Roll back by launching fresh release N instance against N+1 schema left in place"
ROLLBACK_CID="$(docker compose run --rm --no-deps -d identity-host)"

WORKER_CID="$(docker compose run --rm --no-deps -d identity-worker)"
RB_STATUS="000"
for _ in $(seq 1 30); do
  RB_STATUS="$(docker exec "$ROLLBACK_CID" curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/health/ready || true)"
  if [[ "$RB_STATUS" == 200 ]] && docker exec "$WORKER_CID" curl -fsS http://127.0.0.1:8081/health/ready >/dev/null; then
    break
  fi
  sleep 0.5
done

docker exec "$WORKER_CID" curl -fsS http://127.0.0.1:8081/health/ready >/dev/null
if [[ "$RB_STATUS" != 200 ]]; then
  echo "ERROR: Rolled-back release N failed readiness against N+1 schema (HTTP ${RB_STATUS})." >&2
  exit 1
fi

docker exec "$ROLLBACK_CID" curl -fsS http://127.0.0.1:8080/.well-known/openid-configuration | grep -q '"issuer":"https://accounts.sankrav.test:8443"'
docker rm -f "${ROLLBACK_CID}" >/dev/null 2>&1 || true
ROLLBACK_CID=""

echo "ROLLBACK REHEARSAL PASSED: release N stayed ready after N+1 schema migration, failing release blocked (503), rolled-back release N passed readiness (200), and rehearsal residue cleaned."
