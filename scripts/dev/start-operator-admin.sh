#!/usr/bin/env bash
# Local synthetic credentials only. Local database and HTTPS issuer must already be running.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
export IDENTITY_PROJECT="${IDENTITY_PROJECT:-identity-preview}"
secrets=.local-certs/preview/admin
mkdir -p "$secrets"
chmod 700 "$secrets"
if [ ! -s "$secrets/bootstrap.json" ]; then
  python3 scripts/dev/provision-operator.py "$secrets"
fi
openssl pkcs12 -export -in .local-certs/accounts.sankrav.test.pem -inkey .local-certs/accounts.sankrav.test-key.pem \
    -passout "file:$secrets/certificate-password" -out "$secrets/server.pfx.new"
mv "$secrets/server.pfx.new" "$secrets/server.pfx"
# Read-only mounts for the unprivileged runtime. The parent directory is operator-private.
chmod 444 "$secrets/server.pfx" "$secrets/runtime.json"
{
  echo "SELECT 'CREATE ROLE identity_admin_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT'"
  echo "WHERE NOT EXISTS(SELECT FROM pg_roles WHERE rolname='identity_admin_runtime') \gexec"
  printf "ALTER ROLE identity_admin_runtime PASSWORD '%s';\n" "$(cat "$secrets/database-password")"
  echo "SELECT 'CREATE ROLE identity_operator_auth LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT'"
  echo "WHERE NOT EXISTS(SELECT FROM pg_roles WHERE rolname='identity_operator_auth') \\gexec"
  printf "ALTER ROLE identity_operator_auth PASSWORD '%s';\n" "$(cat "$secrets/authentication-password")"
  echo "GRANT CONNECT ON DATABASE sankrav_identity TO identity_admin_runtime, identity_operator_auth;"
  echo "SET ROLE identity_deployer;"
  cat scripts/db/admin.sql scripts/db/admin-workspaces.sql scripts/db/server-changes.sql
  python3 scripts/db/bootstrap-operator-pair.py Local < "$secrets/bootstrap.json"
} | docker compose -p "$IDENTITY_PROJECT" exec -T identity-postgres psql -q -v ON_ERROR_STOP=1 -U postgres -d sankrav_identity
docker compose -p identity-operator -f docker-compose.admin.yml up -d --build --force-recreate --wait --wait-timeout 120
echo "Admin available at https://localhost:8543. Local sign-in details in $secrets/login.txt."
