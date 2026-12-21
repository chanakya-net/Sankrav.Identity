#!/usr/bin/env bash
# Read-only inventory. Never create or remove an application during the handoff.
set -euo pipefail
cd "$(dirname "$0")/../.."
case "${1:-}" in local|lab) project=$1 ;; *) exit 2 ;; esac
root=".local-certs/guided-$project"
test -f "$root/compose.env"
source "$root/compose.env"
compose=(bash scripts/dev/start-publishing.sh "$project")
for unit in identity-host identity-worker identity-publisher identity-admin; do
    ids=$("${compose[@]}" ps -q "$unit")
    test -n "$ids"
    count=0
    for id in $ids; do
        test "$(docker inspect --format '{{.State.Health.Status}}' "$id")" = healthy
        count=$((count+1))
    done
    case "$unit" in identity-host|identity-worker) test "$count" -eq "$GUIDED_COUNT" ;; esac
    echo "$unit healthy ($count)"
done
curl -fsS --cacert "$root/ca.pem" "https://localhost:$GUIDED_ADMIN/health/ready" >/dev/null
curl -fsS --cacert "$root/ca.pem" --resolve "$GUIDED_HOST:$GUIDED_TLS:127.0.0.1" "$GUIDED_ISSUER/.well-known/openid-configuration" |
    python3 -c 'import json,sys; assert json.load(sys.stdin)["issuer"]==sys.argv[1]; print("Issuer verified",sys.argv[1])' "$GUIDED_ISSUER"
"${compose[@]}" exec -T identity-postgres psql -q -v ON_ERROR_STOP=1 -U postgres -d sankrav_identity <<'SQL'
BEGIN READ ONLY;
WITH inventory_counts AS (
SELECT 'products' AS inventory, count(*) FROM identity_products
UNION ALL SELECT 'clients',count(*) FROM identity_client_registrations
UNION ALL SELECT 'OpenIddict clients',count(*) FROM "OpenIddictApplications"
UNION ALL SELECT 'drafts',count(*) FROM identity_registration_drafts
UNION ALL SELECT 'staged',count(*) FROM identity_publication_stage
UNION ALL SELECT 'setups',count(*) FROM identity_application_setups
UNION ALL SELECT 'operations',count(*) FROM identity_application_operations
UNION ALL SELECT 'workload bindings',count(*) FROM identity_bindings
UNION ALL SELECT 'workload directory',count(*) FROM identity_workload_directory
UNION ALL SELECT 'server requests',count(*) FROM admin.server_request
UNION ALL SELECT 'credential grants',count(*) FROM identity_provisioning
UNION ALL SELECT 'effective credentials',count(*) FROM identity_effective_credentials
UNION ALL SELECT 'history',count(*) FROM identity_publication_history
UNION ALL SELECT 'customer accounts',count(*) FROM "AspNetUsers"
UNION ALL SELECT 'scoped operators',count(*) FROM admin.operator_account WHERE product_scopes <> ARRAY['*']::text[]
UNION ALL SELECT 'registry generation',generation FROM identity_registry_generation
UNION ALL SELECT 'onboarding audit',count(*) FROM admin.audit WHERE action LIKE 'applications.%'
)
SELECT json_object_agg(inventory,count) AS inventory, sum(count)=0 AS empty FROM inventory_counts \gset
\echo :inventory
\if :empty
\else
DO $$ BEGIN RAISE EXCEPTION 'Registry is not pristine. No data was changed.'; END $$;
\endif
SELECT count(*) AS independent_operators FROM admin.operator_account o JOIN admin.operator_factor f ON o.id=f.operator_id
WHERE o.state='active' AND '*'=ANY(o.product_scopes) AND ARRAY['applications.manage','applications.approve',
    'applications.validate','applications.publish']::text[] <@ o.grants;
SELECT count(*) AS audit_entries FROM admin.audit;
SELECT kind,count(*) AS serving FROM identity_registry_observations WHERE observed_at>now()-interval '30 seconds' GROUP BY kind;
SELECT idle_fallback_minutes FROM identity_delivery_setting ORDER BY version DESC LIMIT 1;
ROLLBACK;
SQL
for reader in host worker; do
    "${compose[@]}" exec -T "identity-$reader" sh -ec 'test -z "$(ls -A /product-secrets)"'
    "${compose[@]}" exec -T "identity-$reader" cat "/$reader-secrets/$reader-secrets.json" |
        python3 -c 'import json,sys; names=json.load(sys.stdin); assert not any(s.startswith(("identity--code-redemption--","identity--product-invitation--","identity--status-query--","identity--product-signal--","identity--event-delivery--")) for s in names)'
done
echo 'Product credential stores empty'
