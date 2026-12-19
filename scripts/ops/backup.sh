#!/usr/bin/env bash
set -euo pipefail

# Task 22: Create an authenticated (AES-256-CBC + PBKDF2-200k Encrypt-then-MAC HMAC-SHA256)
# logical backup of the Identity database. Requires IDENTITY_BACKUP_PASSPHRASE in environment
# (never hardcoded, never passed on command-line argv).
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${1:-${REPO_ROOT}/.local-backups}"

if [ -z "${IDENTITY_BACKUP_PASSPHRASE:-}" ]; then
  echo "ERROR: IDENTITY_BACKUP_PASSPHRASE must be set in the environment." >&2
  exit 1
fi

CONTAINER="${IDENTITY_PG_CONTAINER:-$(docker compose -f "${REPO_ROOT}/docker-compose.yml" ps -q identity-postgres)}"
if [ -z "${CONTAINER}" ]; then
  echo "ERROR: identity-postgres container is not running." >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
chmod 700 "${OUT_DIR}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_FILE="${OUT_DIR}/identity-${STAMP}.sql.enc"
MAC_FILE="${OUT_FILE}.hmac"

docker exec "${CONTAINER}" pg_dump -U postgres -d sankrav_identity --clean --if-exists \
  | openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt -pass env:IDENTITY_BACKUP_PASSPHRASE -out "${OUT_FILE}"

# Derive MAC key with PBKDF2-HMAC-SHA256 (200,000 iterations + random 16-byte salt)
# so offline guesses against .hmac match the encryption KDF cost; passphrase stays in env only.
python3 - "${OUT_FILE}" "${MAC_FILE}" <<'PY'
import hashlib, hmac, os, sys

enc_path, mac_path = sys.argv[1], sys.argv[2]
passphrase = os.environ["IDENTITY_BACKUP_PASSPHRASE"].encode("utf-8")
salt = os.urandom(16)
mac_key = hashlib.pbkdf2_hmac("sha256", passphrase + b":mac-v2", salt, 200_000, dklen=32)

h = hmac.new(mac_key, salt, hashlib.sha256)
with open(enc_path, "rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        h.update(chunk)

with open(mac_path, "w", encoding="utf-8") as f:
    f.write(f"v2:200000:{salt.hex()}:{h.hexdigest()}\n")
PY
chmod 600 "${OUT_FILE}" "${MAC_FILE}"

echo "${OUT_FILE}"
