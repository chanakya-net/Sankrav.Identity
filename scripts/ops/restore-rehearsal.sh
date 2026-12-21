#!/usr/bin/env bash
set -euo pipefail

# Task 22: Full point-in-time restore rehearsal (Sequence Diagram 3).
# 1. Protects a fresh canary payload with the live Host Data Protection key ring BEFORE backup.
# 2. Captures baseline aggregate counts from the live DB.
# 3. Creates an authenticated encrypted DB backup (AES-256-CBC + PBKDF2-200k HMAC-SHA256)
#    AND an independent encrypted copy of the secret store (separate recovery path, never mounting live volume).
# 4. Verifies PBKDF2-HMAC integrity before decrypting into an isolated PostgreSQL instance.
# 5. Recovers the secret store into an isolated directory, boots an isolated Host against the
#    restored DB + recovered secrets, verifies /health/ready == 200, AND unprotects the pre-backup
#    canary payload to cryptographically prove historical key-ring recovery succeeded.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [ -z "${IDENTITY_BACKUP_PASSPHRASE:-}" ] || [ -z "${IDENTITY_KEY_BACKUP_PASSPHRASE:-}" ]; then
  echo "ERROR: Both IDENTITY_BACKUP_PASSPHRASE and IDENTITY_KEY_BACKUP_PASSPHRASE must be set." >&2
  exit 1
fi

if [ "${IDENTITY_BACKUP_PASSPHRASE}" = "${IDENTITY_KEY_BACKUP_PASSPHRASE}" ]; then
  echo "ERROR: IDENTITY_KEY_BACKUP_PASSPHRASE must be independent from IDENTITY_BACKUP_PASSPHRASE." >&2
  exit 1
fi

LIVE_PG="$(docker compose -f "${REPO_ROOT}/docker-compose.yml" ps -q identity-postgres)"
LIVE_HOST="$(docker compose -f "${REPO_ROOT}/docker-compose.yml" ps -q identity-host)"
if [ -z "${LIVE_PG}" ] || [ -z "${LIVE_HOST}" ]; then
  echo "ERROR: Live identity-postgres and identity-host containers must be running." >&2
  exit 1
fi

LIVE_WORKER="$(docker compose -f "$REPO_ROOT/docker-compose.yml" ps -q identity-worker)"
WORKER_IMAGE="$(docker compose -f "$REPO_ROOT/docker-compose.yml" images -q identity-worker)"
if [[ -z "$LIVE_WORKER" || -z "$WORKER_IMAGE" ]]; then
  echo "A running local Worker is required for the restore rehearsal." >&2
  exit 1
fi

CANARY_PLAIN="restore-canary-$(date -u +%Y%m%dT%H%M%SZ)-$$"
CANARY_CIPHER="$(docker exec "${LIVE_HOST}" dotnet /app/Sankrav.Identity.Host.dll verify-keyring protect "${CANARY_PLAIN}" | tail -n 1)"
if [ -z "${CANARY_CIPHER}" ]; then
  echo "ERROR: Failed to protect pre-backup key-ring canary." >&2
  exit 1
fi

count_tables() {
  docker exec -i "$1" psql -XAtq -U identity_deployer -d sankrav_identity -v ON_ERROR_STOP=1 <<'SQL'
SELECT format('SELECT %L, count(*) FROM %I.%I', schemaname||'.'||tablename, schemaname, tablename)
FROM pg_tables WHERE schemaname IN ('public','admin') ORDER BY schemaname,tablename
\gexec
SQL
}

# Compare ordered, content-sensitive evidence in a quiescent rehearsal, not only row counts.
decision_fingerprint() {
  docker exec -i "$1" psql -XAtq -U identity_deployer -d sankrav_identity -v ON_ERROR_STOP=1 <<'SQL' | openssl dgst -sha256
SET TIME ZONE 'UTC';
SELECT format('SELECT %L,encode(sha256(convert_to(to_jsonb(t)::text,''UTF8'')),''hex'') AS fingerprint FROM %I.%I t ORDER BY fingerprint',
              schemaname||'.'||tablename, schemaname, tablename)
FROM pg_tables WHERE (schemaname='admin' AND tablename IN ('operator_account','session_decision','audit','operator_proposal'))
 OR (schemaname='public' AND tablename IN ('identity_session_tombstones','identity_cases','identity_case_dependencies',
     'identity_client_registrations','identity_session_lifetime_policy','identity_mfa_recovery_requirements',
     'identity_event_applications','identity_product_stream_counters'))
ORDER BY schemaname,tablename
\gexec
SQL
}

BASELINE_COUNTS="$(count_tables "$LIVE_PG")"
BASELINE_DECISIONS="$(decision_fingerprint "$LIVE_PG")"
BASELINE_SUMMARY="$(docker exec "${LIVE_PG}" psql -U identity_readonly_ops -d sankrav_identity -tA -c \
  "SELECT concat_ws(',', total_accounts, registered_clients, feature_switch_count, key_reference_count, captured_delivery_count) FROM public.identity_ops_health_summary")"
BASELINE_MIGRATION="$(docker exec "${LIVE_PG}" psql -U identity_readonly_ops -d sankrav_identity -tA -c \
  'SELECT "MigrationId" FROM public."__EFMigrationsHistory" ORDER BY "MigrationId" DESC LIMIT 1')"

BACKUP_FILE="${1:-$("${REPO_ROOT}/scripts/ops/backup.sh")}"
MAC_FILE="${BACKUP_FILE}.hmac"

if [ ! -f "${BACKUP_FILE}" ] || [ ! -f "${MAC_FILE}" ]; then
  echo "ERROR: Backup file or HMAC file missing: ${BACKUP_FILE}" >&2
  exit 1
fi

# Verify PBKDF2-200k Encrypt-then-MAC integrity tag in constant time before decrypting.
python3 - "${BACKUP_FILE}" "${MAC_FILE}" <<'PY'
import hashlib, hmac, os, sys

enc_path, mac_path = sys.argv[1], sys.argv[2]
with open(mac_path, "r", encoding="utf-8") as f:
    raw = f.read().strip()

parts = raw.split(":")
if len(parts) != 4 or parts[0] != "v2":
    sys.stderr.write("ERROR: Unsupported or corrupted HMAC format.\n")
    sys.exit(1)

if parts[1] != "200000":
    raise SystemExit("Unexpected backup KDF parameters")
iters = 200000
salt = bytes.fromhex(parts[2])
expected = parts[3]
passphrase = os.environ["IDENTITY_BACKUP_PASSPHRASE"].encode("utf-8")
mac_key = hashlib.pbkdf2_hmac("sha256", passphrase + b":mac-v2", salt, iters, dklen=32)

h = hmac.new(mac_key, salt, hashlib.sha256)
with open(enc_path, "rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        h.update(chunk)

if not hmac.compare_digest(h.hexdigest(), expected):
    sys.stderr.write("ERROR: Backup HMAC integrity verification FAILED.\n")
    sys.exit(1)
PY

START_TS="$(date +%s)"
NET_NAME="sankrav-restore-net-$$"
RESTORE_PG="sankrav-restore-pg-$$"
RESTORE_HOST="sankrav-restore-host-$$"
RESTORE_WORKER="sankrav-restore-worker-$$"
WORKER_VOLUME="sankrav-restore-worker-secrets-$$"
RESTORE_SECRETS_VOL="sankrav-restore-secrets-$$"
RECOVERY_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sankrav-key-recovery-XXXXXX")"
chmod 700 "${RECOVERY_DIR}"
cleanup() {
  docker rm -f "$RESTORE_WORKER" >/dev/null 2>&1 || true
  docker volume rm -f "$WORKER_VOLUME" >/dev/null 2>&1 || true
  docker rm -f "${RESTORE_HOST}" "${RESTORE_PG}" >/dev/null 2>&1 || true
  docker volume rm -f "${RESTORE_SECRETS_VOL}" >/dev/null 2>&1 || true
  docker network rm "${NET_NAME}" >/dev/null 2>&1 || true
  rm -rf "${RECOVERY_DIR}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

HOST_IMAGE="$(docker compose -f "${REPO_ROOT}/docker-compose.yml" images -q identity-host)"

key_archive_mac() {
  python3 - "$1" "$2" <<'PYTHON'
import hashlib, hmac, os, pathlib, sys

archive = pathlib.Path(sys.argv[2])
tag = archive.with_suffix(".mac")
secret = os.environ["IDENTITY_KEY_BACKUP_PASSPHRASE"].encode()
salt = os.urandom(16) if sys.argv[1] == "sign" else tag.read_bytes()[:16]
key = hashlib.pbkdf2_hmac("sha256", secret + b":key-archive-v1", salt, 200000)
expected = salt + hmac.digest(key, salt + archive.read_bytes(), "sha256")
if sys.argv[1] == "sign":
    tag.write_bytes(expected)
elif not hmac.compare_digest(tag.read_bytes(), expected):
    raise SystemExit("Secret recovery archive integrity check failed")
PYTHON
}

# Independent secret-store backup & recovery (separate passphrase/copy, never mounting live volume).
# Uses the already-built, digest-pinned HOST_IMAGE (no external unpinned image pull) and keeps
# the recovered file strictly mode 0600 inside an isolated Docker volume.
recover_archive() {
  local service="$1" live="$2" volume="$3" image="$4"
  local archive="$RECOVERY_DIR/$service-secrets.json.enc"
  docker exec "$live" cat "/$service-secrets/$service-secrets.json" |
    openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt -pass env:IDENTITY_KEY_BACKUP_PASSPHRASE -out "$archive"
  chmod 600 "$archive"
  key_archive_mac sign "$archive"
  docker volume create "$volume" >/dev/null
  key_archive_mac verify "$archive"
  openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -pass env:IDENTITY_KEY_BACKUP_PASSPHRASE -in "$archive" |
    docker run --rm -i --network none --user 0 --entrypoint sh -v "$volume:/recovered" "$image" \
      -eu -c 'umask 077; cat > "$1"; chown 1654:1654 "$1"; chmod 600 "$1"' sh "/recovered/$service-secrets.json"
}

recover_archive host "$LIVE_HOST" "$RESTORE_SECRETS_VOL" "$HOST_IMAGE"
recover_archive worker "$LIVE_WORKER" "$WORKER_VOLUME" "$WORKER_IMAGE"

docker network create --internal "${NET_NAME}" >/dev/null
docker run -d --name "${RESTORE_PG}" --network "${NET_NAME}" \
  -e POSTGRES_DB=sankrav_identity \
  -e POSTGRES_USER=postgres \
  -e POSTGRES_PASSWORD=restore-rehearsal-admin-pw \
  postgres:17-alpine >/dev/null

for _ in $(seq 1 30); do
  if docker exec "${RESTORE_PG}" psql -U postgres -d sankrav_identity -c "SELECT 1" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

docker exec -i "${RESTORE_PG}" psql -U postgres -d sankrav_identity -v ON_ERROR_STOP=1 \
  -v deployer_password="${IDENTITY_DEPLOYER_PASSWORD:-local-dev-deployer-password}" \
  -v host_password="${IDENTITY_HOST_PASSWORD:-local-dev-host-password}" \
  -v worker_password="${IDENTITY_WORKER_PASSWORD:-local-dev-worker-password}" \
  -v ops_password="${IDENTITY_OPS_PASSWORD:-local-dev-ops-password}" \
  < "${REPO_ROOT}/scripts/db/bootstrap-roles.sql" >/dev/null

# Restored Admin grants need their original role names. Never permit interactive Admin sign-in on a rehearsal target.
docker exec -i "$RESTORE_PG" psql -Xq -U postgres -d sankrav_identity -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE identity_admin_runtime NOLOGIN NOINHERIT;
CREATE ROLE identity_operator_auth NOLOGIN NOINHERIT;
CREATE ROLE identity_publisher NOLOGIN NOINHERIT;
CREATE ROLE identity_case_custody NOLOGIN NOINHERIT;
CREATE ROLE identity_enrollment NOLOGIN NOINHERIT;
SQL

openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -pass env:IDENTITY_BACKUP_PASSPHRASE -in "${BACKUP_FILE}" \
  | docker exec -i "${RESTORE_PG}" psql -U postgres -d sankrav_identity -v ON_ERROR_STOP=1 >/dev/null

docker exec -i "${RESTORE_PG}" psql -U identity_deployer -d sankrav_identity -v ON_ERROR_STOP=1 \
  < "${REPO_ROOT}/scripts/db/post-migration-grants.sql" >/dev/null

if [[ "$(count_tables "$RESTORE_PG")" != "$BASELINE_COUNTS" ]]; then
  echo "Restored provider or operator table counts differ. Repeat against a quiescent source." >&2
  exit 1
fi

if [[ "$(decision_fingerprint "$RESTORE_PG")" != "$BASELINE_DECISIONS" ]]; then
  echo "Decision history differs. Keep traffic closed and reconcile against independent evidence." >&2
  exit 1
fi

RESTORED_SUMMARY="$(docker exec "${RESTORE_PG}" psql -U identity_readonly_ops -d sankrav_identity -tA -c \
  "SELECT concat_ws(',', total_accounts, registered_clients, feature_switch_count, key_reference_count, captured_delivery_count) FROM public.identity_ops_health_summary")"
RESTORED_MIGRATION="$(docker exec "${RESTORE_PG}" psql -U identity_readonly_ops -d sankrav_identity -tA -c \
  'SELECT "MigrationId" FROM public."__EFMigrationsHistory" ORDER BY "MigrationId" DESC LIMIT 1')"

if [ "${RESTORED_SUMMARY}" != "${BASELINE_SUMMARY}" ] || [ "${RESTORED_MIGRATION}" != "${BASELINE_MIGRATION}" ]; then
  echo "ERROR: Restored DB mismatch. Baseline=${BASELINE_MIGRATION}/${BASELINE_SUMMARY}, Restored=${RESTORED_MIGRATION}/${RESTORED_SUMMARY}" >&2
  exit 1
fi

docker run -d --name "${RESTORE_HOST}" --network "${NET_NAME}" \
  -v "${RESTORE_SECRETS_VOL}:/host-secrets:ro" \
  -e ASPNETCORE_ENVIRONMENT=Local \
  -e "ConnectionStrings__IdentityDb=Host=${RESTORE_PG};Port=5432;Database=sankrav_identity;Username=identity_host_runtime;Password=${IDENTITY_HOST_PASSWORD:-local-dev-host-password}" \
  -e IdentityPlatform__IssuerUri=https://accounts.sankrav.test \
  -e "IdentityPlatform__ExpectedMigrationId=${BASELINE_MIGRATION}" \
  -e IdentityPlatform__DatabaseSslMode=Prefer \
  -e SecretStore__Provider=LocalFile \
  -e SecretStore__LocalStorePath=/host-secrets/host-secrets.json \
  -e SecretStore__ActiveSigningKeyId=kid-local-2026-01 \
  -e SecretStore__ActiveEncryptionKeyId=enc-local-2026-01 \
  -e SecretStore__ActiveDataProtectionKeyId=dp-local-2026-01 \
  "${HOST_IMAGE}" >/dev/null

READY_CODE="000"
for _ in $(seq 1 30); do
  READY_CODE="$(docker exec "$RESTORE_HOST" curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/health/ready || true)"
  if [ "${READY_CODE}" = "200" ]; then
    break
  fi
  sleep 0.5
done

if [ "${READY_CODE}" != "200" ]; then
  echo "ERROR: Isolated host against restored DB failed readiness (HTTP ${READY_CODE})." >&2
  docker logs "${RESTORE_HOST}" >&2
  exit 1
fi

# Cryptographic proof: unprotect the pre-backup canary on the isolated restored Host
# using ONLY the restored PostgreSQL key ring + independently recovered secret store.
RECOVERED_PLAIN="$(docker exec "${RESTORE_HOST}" dotnet /app/Sankrav.Identity.Host.dll verify-keyring unprotect "${CANARY_CIPHER}" | tail -n 1)"
if [ "${RECOVERED_PLAIN}" != "${CANARY_PLAIN}" ]; then
  echo "ERROR: Key-ring recovery proof FAILED (expected '${CANARY_PLAIN}', got '${RECOVERED_PLAIN}')." >&2
  exit 1
fi

# Boot only inside the isolated network. Never forward restored messages.
docker run -d --name "$RESTORE_WORKER" --network "$NET_NAME" \
  -v "$WORKER_VOLUME:/worker-secrets:ro" -e ASPNETCORE_ENVIRONMENT=Local \
  -e "ConnectionStrings__IdentityDb=Host=$RESTORE_PG;Database=sankrav_identity;Username=identity_worker_runtime;Password=${IDENTITY_WORKER_PASSWORD:-local-dev-worker-password}" \
  -e "IdentityPlatform__ExpectedMigrationId=$BASELINE_MIGRATION" \
  -e IdentityPlatform__DatabaseSslMode=Prefer -e SecretStore__Provider=LocalFile \
  -e SecretStore__LocalStorePath=/worker-secrets/worker-secrets.json \
  -e Delivery__ForwardToExternalSinks=false "$WORKER_IMAGE" >/dev/null

for _ in $(seq 1 30); do
  if docker exec "$RESTORE_WORKER" curl -fs http://127.0.0.1:8081/health/ready >/dev/null; then break; fi
  sleep 0.5
done
if ! docker exec "$RESTORE_WORKER" curl -fsS http://127.0.0.1:8081/health/ready >/dev/null; then
  docker logs "$RESTORE_WORKER" >&2 || true
  exit 1
fi
echo "  Restored Worker ready using its own recovered secrets"
END_TS="$(date +%s)"
echo "RESTORE REHEARSAL PASSED in $((END_TS - START_TS))s"
echo "  PBKDF2-200k HMAC-SHA256 verified: ${BACKUP_FILE}"
echo "  Baseline == Restored: migration=${RESTORED_MIGRATION}, counts=${RESTORED_SUMMARY}"
echo "  Isolated restored Host /health/ready: HTTP 200"
echo "  Pre-backup Data Protection canary decrypted on isolated restored Host (independent key recovery verified)"
