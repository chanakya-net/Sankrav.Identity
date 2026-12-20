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
**Go-live checklist:** confirm `enable_signing_key_log_alert = true` is committed in the environment's steady-state tfvars and that Azure Monitor alert `identity-<env>-host-signing-key-degraded` is active before directing traffic.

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

## 6. OIDC Signing Key Rotation, Emergency Denial, and Client Registry

All signing key mutations emit PostgreSQL `pg_notify` alerts to every Host replica and record append-only audit rows in `public.account_audit` (`method = 'signing_key'`, recording `<action>:<key_id>:<actor>`, including `_force` overrides such as `promote_force`, `retire_force`, and `promote_replacement_force`). Timing defaults follow `OidcServer__KeyOverlapHours` (default `24`) and `OidcServer__KeyRotationIntervalDays` (default `90`).

Degraded and total-loss signing-key states (active key unreadable/denied/withdrawn, Key Vault outage on active or non-active keys, retaining a non-denied fallback key, serving a partial JWKS set on a fresh replica, or skipping an unreadable non-active key) increment `sankrav.identity.oidc.key_miss`, log `Signing key unavailable:` (`Critical`) or degraded-state events, and fire the Azure Monitor scheduled query alert `identity-<env>-host-signing-key-degraded` (defined in `infra/tofu/monitoring.tf`).

> **Fresh Azure environment bootstrap (two-step `tofu apply`):** `enable_signing_key_log_alert` is a required variable with no default so environments cannot silently leave signing-key alerts disabled. On a brand-new Log Analytics workspace, `ContainerAppConsoleLogs_CL` does not exist until Host emits its first console logs, and Azure Monitor rejects scheduled query alerts referencing a missing custom table. Run the first `tofu apply` with `-var="enable_signing_key_log_alert=false"`, run `deploy` and `seed-clients`, confirm Host logs arrive in Log Analytics, and then set `enable_signing_key_log_alert = true` in steady-state tfvars and run the second `tofu apply` before go-live.

### Which Azure Container Apps Job runs each command

| Command(s) | Azure Container Apps Job | PostgreSQL Role |
|---|---|---|
| `deploy`, `seed-clients --env <test\|production>` | `caj-id-migrate-<env>` | `identity_deployer` (DDL & full client registry seeding) |
| `list-switches`, `set-switch`, `list-clients`, `set-client-disabled` | `caj-id-switches-<env>` | `identity_host_runtime` (no DDL; column-level `UPDATE` on `disabled` only) |
| `list-keys`, `register-next-key`, `promote-key`, `retire-key`, `deny-key` | `caj-id-switches-<env>` | `identity_host_runtime` (append/roll-forward on `identity_key_references`) |
| `list-event-keys`, `register-event-key`, `promote-event-key`, `retire-event-key`, `deny-event-key` | `caj-id-switches-<env>` | `identity_host_runtime` (append/roll-forward on `identity_event_key_references`) |
| `list-delivery-controls`, `set-delivery-control`, `replay-events` | `caj-id-switches-<env>` | `identity_host_runtime` (event outbox controls & replay) |
| `disable-account`, `enable-account`, `close-account`, `withdraw-contact-verification`, `request-deletion-review` | `caj-id-switches-<env>` | `identity_host_runtime` (audited lifecycle transitions & outbox enqueue) |

### Routine RS256 signing key rotation

1. **Provision secret & Host read access first:** Store the new RSA private key PEM in Key Vault under `identity--signing-key--<new-kid>` and add that secret name to `host_extra_secret_names` in OpenTofu so every Host replica has Key Vault read access before registering it.
2. **Register as `Next` (publishes in JWKS without signing yet):**
   ```sh
   dotnet Sankrav.Identity.Migrations.dll list-keys
   dotnet Sankrav.Identity.Migrations.dll register-next-key <new-kid>
   ```
3. **Confirm `<new-kid>` is live in `/.well-known/jwks` and `verified=True` in `list-keys` BEFORE promoting:**
   ```sh
   curl -fsS https://<issuer>/.well-known/jwks | grep -F "<new-kid>"
   dotnet Sankrav.Identity.Migrations.dll list-keys
   ```
   Host replicas stamp `verified_at_utc` in `identity_key_references` as soon as they successfully load a key from Key Vault. Both `promote-key` and `deny-key --replacement` refuse any `Next` key that no Host replica has verified yet (unless `--force` is explicitly passed).
   (If an unreadable `Next` key is accidentally registered, Host logs an error, increments `sankrav.identity.oidc.key_miss`, and skips it while keeping the working `Current` key active. If an unreadable key is forced into `Current`, running replicas retain their non-denied key set, stay ready to avoid draining all replicas from the load balancer, immediately scrub any denied keys, log a `Critical` alert, and retry every 5 seconds.)
4. **Wait for the overlap window (`OidcServer__KeyOverlapHours`, default 24 hours)** so product verifiers cache the new public key from `/.well-known/jwks`.
5. **Promote `Next` to `Current`** (demotes the prior `Current` key to `Previous`, keeping both published during overlap):
   ```sh
   dotnet Sankrav.Identity.Migrations.dll promote-key <new-kid>
   # Pass --force only during an authorized emergency override
   ```
6. **When updating `var.active_signing_key_id` in OpenTofu:** Keep `identity--signing-key--<old-kid>` in `host_extra_secret_names` until `<old-kid>` is retired in Step 7! OpenTofu grants Key Vault secret read access only to `active_signing_key_id` plus `host_extra_secret_names`; removing `<old-kid>` before retirement revokes Host read access to the `Previous` key.
7. **Wait another overlap window, then retire the `Previous` key** (removes it from JWKS) and remove `<old-kid>` from `host_extra_secret_names`:
   ```sh
   dotnet Sankrav.Identity.Migrations.dll retire-key <old-kid>
   ```

### Recovering from an accidental bad key promotion

> **Warning — do NOT restart, scale out, or redeploy `ca-id-host-<env>` during recovery:** Existing replicas keep signing with their retained verified key set and stay ready (preventing a load-balancer drain), whereas any newly started replica has no prior key set and will return `/.well-known/jwks` HTTP `500`/`503` and `/health/ready` HTTP `503` until recovery completes.

Because signing keys roll forward only, a `Previous` key cannot be promoted back to `Current`. If a mistyped or unreadable key was forced into `Current`:

1. Provision a new readable RSA key in Key Vault (`identity--signing-key--<good-next-kid>`) and add it to `host_extra_secret_names` (do not restart running replicas yet).
2. Register it as `Next`:
   ```sh
   dotnet Sankrav.Identity.Migrations.dll register-next-key <good-next-kid>
   ```
   Running replicas verify `<good-next-kid>` even while `Current` is unreadable, stamp `verified_at_utc`, and publish `<good-next-kid>` in `/.well-known/jwks` alongside the retained active key so clients can cache it before the switch.
3. Confirm `<good-next-kid>` appears in `/.well-known/jwks` and `verified=True` in `list-keys`.
4. Deny the bad `Current` key and atomically promote the verified replacement (no `--force` required):
   ```sh
   dotnet Sankrav.Identity.Migrations.dll deny-key <bad-kid> --replacement <good-next-kid>
   ```

If `Current` was denied **without** a replacement (no `Current` key exists):

1. Provision a readable RSA key in Key Vault and register it as `Next` (`register-next-key <good-next-kid>`).
2. Confirm `verified=True` in `list-keys` (Host replicas still verify `Next` keys even when no `Current` key exists).
3. Promote it without `--force` (`promote-key <good-next-kid>` — the overlap wait is bypassed automatically when no `Current` key exists, while Host readability verification remains enforced).

### Emergency signing key denial (one-way, irreversible)

> **Warning:** Denying a key is irreversible (enforced by the `immutable_denied_signing_key` PostgreSQL trigger). Denying the only `Current` key **without** a `--replacement` key in `Next` state stops token signing immediately and causes `/.well-known/jwks` to return HTTP `503` (or `500` if credentials cannot load) across all replicas until a replacement key is registered and promoted. Before running `deny-key --replacement <next-kid>`, confirm `<next-kid>` is already visible in `/.well-known/jwks`.

```sh
# Preferred: deny compromised key and atomically promote a pre-staged Next replacement
dotnet Sankrav.Identity.Migrations.dll deny-key <compromised-kid> --replacement <next-kid>

# Without replacement (halts signing until a new key is registered and promoted)
dotnet Sankrav.Identity.Migrations.dll deny-key <compromised-kid>
```

After running `deny-key`, **confirm `<compromised-kid>` has disappeared from `/.well-known/jwks` across every running Host replica** (do not rely solely on a `0` exit code from the CLI; verify replicas received the notification or reconnected and reloaded).

### Client registry seeding, emergency disable, and product cutover

- **Seed reviewed environment clients on every fresh environment and registry change (run via `caj-id-migrate-<env>` as `identity_deployer`):**
  ```sh
  dotnet Sankrav.Identity.Migrations.dll seed-clients --env <local|test|production>
  dotnet Sankrav.Identity.Migrations.dll list-clients
  ```
- **Emergency disable vs. enabling at cutover (run via `caj-id-switches-<env>` as `identity_host_runtime`, or via the admin page):** `seed-clients` preserves `disabled = true` on existing rows so a redeploy cannot accidentally re-enable an emergency-disabled client, and automatically disables any client removed from that environment's seed file. Disabling an app stops new sign-ins only: disabled apps continue receiving back-channel logout calls so active sessions can still be revoked, and product lifecycle events continue even if all of a product's apps are disabled. If an app is retired or compromised and must not receive logout or event traffic, pause its `client_logout` delivery control as well (and pause `product_events` if needed) using the CLI below or the admin page. To intentionally disable a client in an emergency or enable a client for Phase 2/3 product cutover, run the audited command:
  ```sh
  dotnet Sankrav.Identity.Migrations.dll set-client-disabled <clientId> true --reason "INC-1234 compromise"
  dotnet Sankrav.Identity.Migrations.dll set-client-disabled <clientId> false --reason "CHG-5678 product cutover"
  ```
- **Deployment prerequisite:** `deploy` requires `SecretStore__ActiveSigningKeyId` outside `Development`/`Local`/`Testing` and fails closed if missing. OpenTofu wires `var.active_signing_key_id` into both the Host and `caj-id-migrate-<env>`. Run `seed-clients --env <env>` on `caj-id-migrate-<env>` after `deploy` on fresh environments so the reviewed clients are registered.

## 7. Event Signing Keys, Delivery Controls, Replay, and Account Lifecycle

In Azure / Production (`IdentityPlatform__ExposeInternalEndpoints=false`), all `/internal/*` endpoints return `404` on Host. Run all event-key, delivery-control, replay, and account-lifecycle operations through the non-DDL Container Apps Job `caj-id-switches-<env>` (`identity_host_runtime`).

### Worker egress for product receivers

Configure `product_egress_cidrs` in OpenTofu (`infra/tofu/variables.tf`) with the HTTPS CIDR ranges of product event-receiver and back-channel logout endpoints. OpenTofu creates Worker-only outbound port 443 NSG rules (`AllowProductReceiver-*`), keeping Host egress isolated from product endpoints and keeping email/SMS provider CIDRs separate under `approved_egress_cidrs`.

### Event & back-channel logout signing key rotation (`/.well-known/event-jwks`)

Event signing keys are isolated from OIDC ID-token keys: private keys live in Key Vault under `identity--event-key--<ekid>` (Worker-only read access; Host reads only public JWKs from PostgreSQL).

```sh
# Inspect event signing keys
dotnet Sankrav.Identity.Migrations.dll list-event-keys

# 1. Store private RSA key in Key Vault as identity--event-key--<new-ekid> and grant Worker read access
#    (var.active_event_signing_key_id / var.worker_extra_secret_names).
# 2. Register public JWK as Next (published on /.well-known/event-jwks immediately without signing yet)
dotnet Sankrav.Identity.Migrations.dll register-event-key <new-ekid> --public-jwk '<jwk-json>'

# 3. Wait for product verifiers to cache /.well-known/event-jwks, then promote Next -> Current
dotnet Sankrav.Identity.Migrations.dll promote-event-key <new-ekid>

# 4. After overlap window, retire Previous key (removes it from /.well-known/event-jwks)
dotnet Sankrav.Identity.Migrations.dll retire-event-key <old-ekid>

# Emergency denial (irreversible; optionally promotes a pre-staged Next replacement atomically)
dotnet Sankrav.Identity.Migrations.dll deny-event-key <compromised-ekid> --replacement <next-ekid>
```

### Delivery controls, pause/resume, replay, and alert triage

Azure Monitor alert `identity-<env>-worker-event-delivery-degraded` fires whenever Worker logs `Event outbox lag alert` (pending age exceeds threshold) or `Event outbox quarantine alert` (non-zero quarantined rows).

- **Pausing product event delivery (`product_events`)**: pauses all outbox claiming for that product; pending rows remain queued and deliver when re-enabled.
- **Pausing back-channel logout (`client_logout`)**: signed lifecycle events still deliver once and transition to `logout_paused` (avoiding duplicate event posts and false lag alerts); re-enabling `client_logout` immediately schedules all remaining `logout_paused` rows for logout-only delivery without needing a manual replay. Logouts paused longer than the retention period (37 days by default, once any associated session tombstone has expired) are dropped by scheduled cleanup and are not sent on resume.
- **Disabling vs. pausing a retired or compromised app:** disabling an app (`set-client-disabled` or the admin page) blocks new sign-ins only — back-channel logout calls still deliver to disabled apps and product events still deliver even when all apps for a product are disabled. For a retired or compromised app, also pause its `client_logout` delivery control (and `product_events` if the whole product should stop receiving events).
- **Replaying outbox rows (`replay-events`)**: resets `status = 'pending'`, `attempts = 0`, `event_delivered_at_utc = NULL`, and schedules immediate delivery for the given product and stream-position range.

```sh
# List current pause/resume overrides
dotnet Sankrav.Identity.Migrations.dll list-delivery-controls

# Pause or resume event delivery for a product
dotnet Sankrav.Identity.Migrations.dll set-delivery-control product_events retail false --reason "INC-101 receiver maintenance"
dotnet Sankrav.Identity.Migrations.dll set-delivery-control product_events retail true --reason "INC-101 receiver restored"

# Pause or resume back-channel logout for an OIDC client (resuming immediately wakes logout_paused rows)
dotnet Sankrav.Identity.Migrations.dll set-delivery-control client_logout retail-web-local false --reason "INC-102 logout bug"
dotnet Sankrav.Identity.Migrations.dll set-delivery-control client_logout retail-web-local true --reason "INC-102 logout fixed"

# Replay delivered or quarantined events in a position range (resets attempts to 0)
dotnet Sankrav.Identity.Migrations.dll replay-events --product retail --from-position 100 --to-position 150
```

### Account lifecycle, contact verification withdrawal, and deletion review

Every command runs transactionally, appends an audit row attributed to `job:<db_role>@<execution_id>`, and enqueues signed lifecycle events for every linked product. `disable-account`, `close-account`, and `withdraw-contact-verification` increment `security_revision`, regenerate `SecurityStamp`, and revoke active sessions; `enable-account` increments `security_revision` without restoring prior sessions; `request-deletion-review` records a case event without changing `security_revision`.

```sh
# Disable an active or pending account (revokes all sessions; remembers pre-disable state so re-enable cannot skip verification)
dotnet Sankrav.Identity.Migrations.dll disable-account <accountId> --reason "INC-201 fraud hold"

# Re-enable a disabled account (restores active or pending based on contact verification state)
dotnet Sankrav.Identity.Migrations.dll enable-account <accountId> --reason "INC-201 hold cleared"

# Permanently close an account (irreversible; revokes all sessions, tombstones sessions, emits AccountClosed)
dotnet Sankrav.Identity.Migrations.dll close-account <accountId> --reason "USR-301 account closure"

# Withdraw verification on a contact (refuses removing an active account's last verified sign-in contact; disable first if needed;
# bumps contact_version and security_revision, revokes active sessions, and emits VerificationWithdrawn + SecurityRevisionChanged)
dotnet Sankrav.Identity.Migrations.dll withdraw-contact-verification <accountId> <contactId> --reason "SEC-401 bounce/reassignment"

# Record an audited deletion-review case ID (does not alter security_revision or sessions)
dotnet Sankrav.Identity.Migrations.dll request-deletion-review <accountId> --case-id "DEL-2026-0042"
```
