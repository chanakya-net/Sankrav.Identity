#!/usr/bin/env bash
# Deploy empty Identity only, with private fresh credentials and no product services.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
case "${1:-}" in
  lab) project=guided-lab ;;
  local) project=guided-local ;;
  rehearsal) project=product-rehearsal ;;
  *) echo "Choose lab (isolated tests), local (manual handoff) or rehearsal (product checks)." >&2; exit 2 ;;
esac
root=".local-certs/$project"
if [[ "$project" == guided-local && -n "${IDENTITY_GUIDED_INSTALLATION:-}" ]]; then
  root="$IDENTITY_GUIDED_INSTALLATION"
  project=sankrav-identity
  [[ -f "$root/compose.env" && "$root" == /* ]] || exit 2
fi
mkdir -p "$root"
chmod 700 "$root"
python3 scripts/dev/publishing-material.py "$root"
python3 scripts/dev/local-custody.py "$root/admin" configure
compose=(docker compose --env-file "$root/compose.env" -p "$project" -f docker-compose.yml -f docker-compose.admin.yml
  -f docker-compose.publishing.yml)
if [[ "$project" == product-rehearsal ]]; then
  compose+=(-f infra/rehearsal/identity.yml)
fi
compose+=(--profile https)
if [ "$#" -gt 1 ]; then
  shift
  exec "${compose[@]}" "$@"
fi
"${compose[@]}" build
"${compose[@]}" up -d --wait identity-postgres
"${compose[@]}" run --no-deps --rm identity-migrate
{
  for pair in identity_admin_runtime:admin/database-password identity_operator_auth:admin/authentication-password identity_publisher:publisher-password \
              identity_enrollment:admin/identity_enrollment identity_case_custody:admin/identity_case_custody
  do
    role="${pair%:*}"
    echo "SELECT 'CREATE ROLE $role LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT'"
    echo "WHERE NOT EXISTS(SELECT FROM pg_roles WHERE rolname='$role') \gexec"
    printf "ALTER ROLE %s PASSWORD '%s';\n" "$role" "$(cat "$root/${pair#*:}")"
    echo "GRANT CONNECT ON DATABASE sankrav_identity TO $role;"
  done
  echo "SET ROLE identity_deployer;"
  cat scripts/db/admin.sql scripts/db/admin-workspaces.sql scripts/db/publisher-grants.sql \
    scripts/db/server-changes.sql scripts/db/enrollment.sql scripts/db/case-custody.sql
  python3 scripts/db/bootstrap-operator-pair.py Local < "$root/admin/bootstrap.json"
  python3 scripts/dev/local-custody.py "$root/admin" bootstrap
} | "${compose[@]}" exec -T identity-postgres psql -q -v ON_ERROR_STOP=1 -U postgres -d sankrav_identity
count=$(sed -n 's/^GUIDED_COUNT=//p' "$root/compose.env")
"${compose[@]}" up -d --wait --wait-timeout 180 --scale identity-host="$count" --scale identity-worker="$count"
echo "Admin at https://localhost:$(sed -n 's/^GUIDED_ADMIN=//p' "$root/compose.env"). Operator access in $root/admin."
