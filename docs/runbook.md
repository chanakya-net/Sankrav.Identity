# Sankrav Identity Operations Runbook

## 1. Start and Stop (Local Compose)

```sh
docker compose up -d --build
docker compose ps
docker compose down
```

Verify both processes report healthy:
```sh
curl -fsS http://127.0.0.1:5100/health/live
curl -fsS http://127.0.0.1:5100/health/ready
curl -fsS http://127.0.0.1:5101/health/live
curl -fsS http://127.0.0.1:5101/health/ready
```

## 2. Deploy (Migration Before Rollout)

1. Run `dotnet Sankrav.Identity.Migrations.dll deploy` as `identity_deployer`. This command migrates, applies grants transactionally and verifies the schema. Stop on any failure.
2. Roll out Host as `identity_host_runtime` and wait for HTTP 200 on `/health/ready`.
3. Roll out Worker as `identity_worker_runtime` and wait for HTTP 200 on its private readiness probe.
4. Shift traffic and retire old revisions. Neither runtime process runs migrations.

## 3. Roll Back a Release

- **Before real customers (clean-start window):** Redeploy the previous digest-pinned image and, if schema changed incompatibly, run `scripts/dev/drop-recreate-db.sh` (which sets `IDENTITY_ALLOW_DESTRUCTIVE_COMMANDS=true`; destructive commands are blocked in `Production` and require explicit opt-in elsewhere).
- **After real customers exist:** Redeploy the previous digest-pinned Host/Worker image against the forward-compatible schema left in place. Readiness checks presence of `ExpectedMigrationId` in `__EFMigrationsHistory` (not exact latest equality), so Release N stays Ready across N+1 schema migrations and rollbacks. Never roll back via database restore for a code bug.
- Run `bash scripts/ops/rollback-rehearsal.sh` on an isolated synthetic local project. Check that both processes stay live while the missing migration returns readiness 503 and that both recover after rollback.

### Browser cookie continuity

Start the HTTPS profile and supply a trusted, locally available previous Host image compatible with the current schema.
Keep the same Compose project name for both commands. Use only a synthetic Local stack with Mailpit, the SMS simulator,
the local CA and Chromium available to Playwright. Reserve loopback port 8444 for the second proxy.

```sh
docker compose --profile https up -d --build --wait
scripts/ops/verify-rollback-cookie.sh "$PREVIOUS_HOST_IMAGE"
```

Verify the bidirectional continuity message and successful password and SMS journeys. The browser script bypasses
certificate errors. Use the separate CA-verified curl checks for trust. Confirm temporary proxies and Host replicas
are gone even if the check fails. Keep the normal Compose stack for later checks.

## 4. Authenticated Encrypted Backup and Point-in-Time Restore

```sh
# Authenticated encrypted backup (AES-256-CBC + PBKDF2-200k HMAC-SHA256 Encrypt-then-MAC;
# IDENTITY_BACKUP_PASSPHRASE is required with no default and passed via env, never argv)
IDENTITY_BACKUP_PASSPHRASE="<strong-db-secret>" bash scripts/ops/backup.sh

# Isolated restore rehearsal (requires a SECOND independent IDENTITY_KEY_BACKUP_PASSPHRASE;
# protects a canary payload pre-backup, verifies PBKDF2-200k HMAC, independently backs up and
# recovers separate Host and Worker secret archives, checks both isolated readiness endpoints, and unprotects
# the pre-backup canary on the restored Host to prove historical key-ring recovery)
IDENTITY_BACKUP_PASSPHRASE="<strong-db-secret>" \
  IDENTITY_KEY_BACKUP_PASSPHRASE="<independent-key-secret>" \
  bash scripts/ops/restore-rehearsal.sh
```

The rehearsal requires a running local PostgreSQL, Host and Worker before taking a backup. It encrypts and
authenticates each service secret archive independently with the recovery passphrase, restores them into
separate volumes and starts both processes on an isolated network. Forwarding stays disabled. Check Worker
logs on failure and confirm scratch volumes and containers were removed.

Before serving traffic from a restored copy, verify the following conditions.
1. PBKDF2-200k backup HMAC-SHA256 verifies before decryption.
2. Schema version and `public.identity_ops_health_summary` counts match baseline.
3. Isolated Host startup passes `/health/ready` AND unprotects a pre-backup canary payload using the independently recovered secret store (proving historical Data Protection key ring decryption, not just fresh key minting).
4. Restored Worker returns 200 on its private readiness endpoint using only its recovered secret volume.
5. (Stage 7) Revocation replay, closed-account suppression, and product reconciliation complete.

## 5. Operating Feature Switches & Credential Rotation

- **In Azure / Production (`IdentityPlatform__ExposeInternalEndpoints=false`):** `/internal/*` is disabled on the public Host (`404`). Operators manage feature switches exclusively through the dedicated non-DDL Container Apps Job (`caj-id-switches`, connected as `identity_host_runtime`, which cannot run DDL or alter `identity_feature_switch_audits`).
  ```sh
  # List switches
  dotnet Sankrav.Identity.Migrations.dll list-switches

  # Toggle a switch with validated reason (actor derived automatically as job:<db_role>@<execution_id>)
  dotnet Sankrav.Identity.Migrations.dll set-switch sms_delivery false \
    --reason "Temporary SMS spend cap"
  ```
  **Correlating switch audit rows to a human operator:** The `actor` column in `identity_feature_switch_audits` records `job:<db_role>@<CONTAINER_APP_JOB_EXECUTION_NAME>` (indirect attribution — it identifies the specific Container Apps Job execution, not a self-declared person). To identify the human Entra ID operator who triggered a change, match `<execution_id>` against the Azure Activity Log for `caj-id-switches`:
  ```sh
  az monitor activity-log list \
    --resource-group rg-sankrav-identity-<env> \
    --offset 7d \
    --query "[?contains(resourceId, 'caj-id-switches')].{time:eventTimestamp, caller:caller, operation:operationName.value, status:status.value}" \
    -o table
  ```
- **In Local / Development / Testing (`IdentityPlatform__ExposeInternalEndpoints=true`):** Caddy still blocks `/internal/*` with `404` at the HTTPS edge. Direct loopback access (`127.0.0.1:5100`) requires constant-time authenticated service headers (`X-Internal-Service-Key`, `X-Internal-Service-Scope: platform-admin | test-sink`, and optional allow-listed `X-Internal-Principal` for per-operator attribution). Audit rows are immutable to `identity_host_runtime` (`UPDATE`/`DELETE` revoked).

Credentials are isolated by purpose and scope (`identity--<purpose>--<scope>`):
- `platform-admin` per allow-listed operator principal (e.g. `host`, `ops-alice`) — feature switch administration (local/dev)
- `test-sink` (`host`) — non-production delivery test sink (gated by `ExposeInternalEndpoints=true`, `Delivery:EnableTestSinkApi=true`, `RestrictRecipientsToAllowList=true`, `AllowedEmailDomains`, and `AllowedSmsPrefixes`)
- `code-redemption` per confidential client (`stub-web`, `retail-web-local`, `garage-web-local`)
- `event-delivery` per product (`retail`, `garage`)
- `status-query` per product (`retail`, `garage`)

To rotate one credential (e.g. `status-query` for `retail`):
1. Store the new secret value under `identity--status-query--retail` in Key Vault (or local secret store).
2. Restart or wait for the 60-second credential cache TTL to pick up the new version.
3. Verify `code-redemption` and `event-delivery` remain unaffected.

To rotate the Data Protection master key:
1. Add the new 256-bit key under a new key ID in Key Vault (`ActiveDataProtectionKeyId`).
2. Keep the previous master key ID available in Key Vault until existing ring keys expire; versioned AES-256-GCM envelopes (`<encryptedSecret version="1" keyId="...">`) automatically decrypt old keys using their tagged `keyId` and wrap new keys under the new active key ID. Readiness caches its database result for five seconds. A separate monitor checks the secret store every 30 seconds when healthy and retries failures after five seconds. Active master-key metadata has a 60-second positive cache. Full persisted-ring decryption and signing and encryption credential reload run at startup and every five minutes when healthy, retrying after five seconds on failure. Preserve old wrapping keys while any retained ring or backup needs them.

## Resource growth and Azure test deployment

Use the [resource growth log](evidence/platform-review/README.md) for each comparable workload. Retain failed runs,
context and an explanation. The [Azure proposal](azure-proposal.md) records flexible sizing and outstanding approvals.
After approval, review an environment-specific OpenTofu plan with the encrypted backend, approved registry digests,
issuer hostname, breach data and initial sizes. Provision identities, private networking and the database before
secret population and role bootstrap. Run the migration job before directing traffic to the new revisions.
Record revision IDs, readiness, discovery, JWKS, delivery checks, resource samples and rollback digests.

For a deployment fault, restore the previous compatible Host and Worker revisions. For database loss, restore
to a separate server at the selected recovery point and leave the original intact. Verify private networking,
grants, migration history, counts and key-ring recovery before switching traffic. Recover the corresponding vault
secret versions first. Missing historical DP keys can invalidate sessions. Stop cutover if the canary fails.
During signing-key rotation, load and verify the overlap key set on all replicas before activating a new key.
Retain old verification keys through the longest credential lifetime plus overlap. Roll connection-secret revisions
one service at a time, verify a fresh connection and retire old credentials after the prior replicas drain.
The Azure steps still require an approved test subscription and a second operator.

### Custom issuer and remote soak verification

After an approved deployment, compare the Host's ingress `customDomains` entry against the intended issuer,
`SniEnabled` and the full managed certificate resource ID. The dedicated Host owns this list. Inspect the plan
before adding aliases. Confirm the DNS CNAME, verification TXT and full certificate chain from outside the VNet.
Check that discovery advertises the same HTTPS issuer and that its JWKS endpoint works. Keep traffic off an
unbound hostname. Verify the next plan detects any binding drift. Teardown must account for certificate
dependencies and remove the binding before removing an in-use certificate.

Use `scripts/perf/load-soak.py` from the repository root. An HTTPS Host URL alone selects staging mode and
never reads Compose secrets. Pass an optional HTTPS Worker URL only from a runner with private access.
Azure mode requires both app resource IDs, an authenticated Azure CLI and read access to Azure Monitor.

```sh
python3 scripts/perf/load-soak.py --host-url "$ISSUER" --azure-host-id "$HOST_ID" --azure-worker-id "$WORKER_ID" \
  --soak-seconds 28800 --out artifacts/perf/azure-soak.json
```

The runner warms each endpoint, measures the initial request count and uses 50 requests per endpoint per round.
It checkpoints the report each minute. A failed batch is retried once on fresh connections and recorded even
after recovery. Metrics are collected at the end, including failure paths. Check incomplete windows, first-minute
restart deltas and lost pods against Azure scaling events. Expected scale-in can also cause a continuity failure.
Retain failed runs and explain material changes in the [growth log](evidence/platform-review/README.md).
