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
On a suspected signing or encryption key compromise, drain the affected replicas immediately. Disable the
secret and rotate the key. A healthy replica normally reloads every five minutes. At refresh, a 401 or 403
withdraws the complete credential set and clears cached server options. The vault adapter classifies this
internally as `KeyCustody.VaultAccessDenied`. Refresh does not log or expose this code. With database and
schema checks passing, `/health/ready` returns HTTP 503 with `Platform.SigningKeyUnavailable` when required
credentials are unhealthy, or `Platform.SecretStoreUnavailable` if the separate vault health probe also fails.
The credential refresh loop retries after five seconds. This fail-closed choice also stops issuance
during temporary permission or network-policy mistakes. Check secret status, networking and RBAC because
an access denial alone cannot establish compromise. The internal service credential cache retains a missing
credential result for five seconds.
Access denials do not use that cache. Transport failures, throttling and server
errors retain the last complete set while readiness fails. Verify the new keys, readiness and JWKS on every
replica before resuming traffic. Withdrawal cannot invalidate previously issued credentials at downstream clients.
The Azure steps still require an approved test subscription and a second operator.

### Custom issuer and remote soak verification

After an approved deployment, compare the Host's ingress `customDomains` entry against the intended issuer,
`SniEnabled` and the full managed certificate resource ID. The dedicated Host owns this list. Inspect the plan
before adding aliases. Confirm the DNS CNAME, verification TXT and full certificate chain from outside the VNet.
Check that discovery advertises the same HTTPS issuer and that its JWKS endpoint works. Keep traffic off an
unbound hostname. Verify the next plan detects any binding drift. Keep inline secrets out of the Host app.

For existing environments, first apply the updated cleanup action with the issuer unchanged. Confirm
`azapi_resource_action.unbind_issuer[0]` is in state and its stored body includes the current ingress settings.
A destroy action uses its previously saved body. From `infra/tofu`, check the saved plan before applying it.
Keep the plan protected. Its JSON may contain secrets, so pipe it directly to the checker.

```sh
set -o pipefail
tofu show -json "$PLAN" | python3 check-issuer-plan.py
```

The checker rejects an isolated certificate replacement, duplicate or deposed issuer entries, and malformed plans.
On removal or rotation it checks the saved destroy-time PATCH in `change.before.body`. If that body lacks
the Host ingress settings, apply the update with the existing issuer unchanged and generate a new plan.
A corrected `after` body in the rotation plan cannot fix the old destroy action. OpenTofu alone does not
enforce this guard.
For a manual reissue include both `-replace='azurerm_container_app_environment_managed_certificate.issuer[0]'`
and `-replace='azurerm_container_app_custom_domain.issuer[0]'` when creating the plan.
Drain traffic and review the replacement plan. The cleanup PATCH clears **all** custom domains on this Host.
Stop if there are unmanaged aliases. On rotation the plan must replace the cleanup action and TLS binding,
even when the app ID stays the same. Verify the cleanup preserves external HTTPS, target port 8080, auto
transport and 100% traffic to the latest revision. Verify that the old binding clears before certificate
deletion. Recheck the new binding, public handshake, discovery and client configuration before restoring traffic.

In the first approved disposable Azure environment, also test a separate unbind using the existing hostname,
`bindingType = "Disabled"` and no certificate ID. Confirm the hostname remains registered, the old certificate
can be deleted, reissuance succeeds, ingress is unchanged and a subsequent plan is clean. Retain the paired
replacement guard until all of these are verified.
After removal verify the generated hostname and issuer. After full teardown check for leftover certificates and DNS.

Use `scripts/perf/load-soak.py` from the repository root. An HTTPS Host URL alone selects staging mode and
never reads Compose secrets. Only supply `--worker-url` for a separate staging service with HTTP ingress over TLS.
The Azure Worker has no HTTP ingress. Monitor it through `--azure-worker-id` alone.
Azure mode requires both app resource IDs, an authenticated Azure CLI and read access to Azure Monitor.

```sh
python3 scripts/perf/load-soak.py --host-url "$ISSUER" --azure-host-id "$HOST_ID" --azure-worker-id "$WORKER_ID" \
  --soak-seconds 28800 --out artifacts/perf/azure-soak.json
```

The runner warms each endpoint, measures the initial request count and uses 50 requests per endpoint per round.
It checkpoints the report each minute. Each concurrent stream may reconnect once, only on its first GET
when the socket was already open before the batch and drops before a response is available. Eligible errors are
`RemoteDisconnected`, `BrokenPipeError` and `ConnectionResetError`. After any successful GET on that stream,
a disconnect fails the batch even if the socket was previously idle. Other streams keep their completed
requests. Latency includes the interrupted attempt and reconnect. A failure on another concurrent request
takes precedence over recovery. Timeouts, TLS errors, refused connections, failures on fresh sockets, truncated
responses, protocol errors and non-200 responses fail the batch immediately. Inspect `request_failures` for
elapsed batch time and errors. A failed retry still counts as one failed batch.

`recovered_reconnects` retains warm-up events. `reconnect_rate` counts affected batches once across the burst
and steady rounds, excluding warm-up. More than 1% prompts review. More than 10% with at least 20 measured
batches fails the run. These initial thresholds distinguish isolated idle socket closures from repeated resets.
Revisit them with measured proxy behavior. The p95 gate remains independent.
Collection continues through request failures. Azure Monitor queries include a five-minute baseline. Inspect
one-minute restart deltas and resets from the baseline onward and check lost pods against scaling events.
Expected scale-in can also cause a continuity failure. The runner waits for late CPU, memory and restart
samples twice for 30 seconds each. A remaining gap or missing tail for any replica fails the run.
Memory regression uses full minutes after warm-up and the initial burst. If a replica first appears in the final
complete minute or later and supplies fewer than two steady points, review it separately. Earlier replicas
and runs without a known end time still require two points. Missing expected minutes
still fail coverage. Growth warnings prompt review.
Retain failed runs and explain material changes in the [growth log](evidence/platform-review/README.md).
