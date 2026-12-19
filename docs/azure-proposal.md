# Sankrav Identity — Azure Test Environment Proposal

**Status:** Proposed design for operations and cost review before provisioning (Stage 2, Task 17).  
**Availability targets:** Explicitly deferred until the production Azure deployment design (Spec §§13.4, 14).

## Track resource growth over time

The goal is to track and explain resource growth across releases. Use the local limits as a repeatable test profile.
An increase can be justified by a new capability, more traffic, a larger dataset or a deliberate cache. Compare
equivalent workloads before attributing the increase. Record the workload, code revision, per-service CPU and RAM,
starting and peak memory, steady-state trend, latency, allocation rate, failures, explanation and next decision in the
[resource growth log](evidence/platform-review/README.md). Preserve failed runs and attach the raw samples.
Investigate steady growth at constant load even when a larger machine would mask it. When sizing changes, record
results for both sizes so later measurements remain comparable. A threshold crossing prompts investigation.
An OOM kill, restart or unavailable service remains an operational failure.

In the [local 60-second comparison](evidence/platform-review/README.md#same-build-with-two-memory-profiles),
Worker peak working set was about 107 MiB at both 128 and 512 MiB. The 128 MiB run recorded five cgroup max
events and the larger run recorded none. Keep tracking these figures as more capabilities are enabled.

## Azure sizing is flexible

The owner confirmed on 19 December 2026 that CPU and RAM are starting estimates. Size Host and Worker independently.
The 256 MiB Host and 128 MiB Worker limits are local Compose and CI regression baselines. They do not cap Azure resources.
The Stage 3 Worker reached its local cgroup limit including cache without an OOM kill. Earlier working-set samples do
not establish spare capacity. Measure CPU throttling, p95 and p99 latency, GC pauses, working set, queue age and retries
under the same workload before and after resizing. Increase resources when those measurements warrant it.

| Consumption example per replica | CPU | RAM |
| --- | ---: | ---: |
| Initial cost estimate | 0.25 vCPU | 0.5 GiB |
| Larger instance | 1 vCPU | 2 GiB |
| Higher throughput or memory demand | 2 vCPU | 4 GiB |

These examples follow the [Container Apps resource combinations](https://learn.microsoft.com/en-us/azure/container-apps/containers#configuration).
For example, set `runtime_cpu = { host = 2, worker = 1 }` to allocate 4 GiB and 2 GiB on Consumption.
For 1 vCPU with 4 GiB, set the selected CPU to 1 and use `dedicated_memory_gib = { host = 4 }` for a
Dedicated E4 Host. The E4 configuration reserves room for node overhead by limiting each request to 3.5 vCPUs
and 30 GiB. These are planning limits for that profile only. Confirm actual node capacity and regional availability.
Select a larger profile if measurements justify more resources and update the cost estimate.
Each service defaults to a managed heap limit of 65% of its container RAM. Server GC defaults on at 2 vCPUs.
Override these defaults in `runtime_limits` with the DB pool and replica bounds. The 64/32 MiB caps live only in
Compose. See [runtime verification and examples](evidence/platform-review/runtime-follow-up.md).
Recalculate cost for the selected sizes and replica counts before provisioning. The examples authorize no deployment.

## Architecture (`infra/tofu/main.tf`)

- **Dedicated Container Apps & Jobs:**
  - `Sankrav.Identity.Host`: Configurable via `var.runtime_cpu.host` (starting Consumption estimate `0.25` vCPU / `0.5Gi`, scalable to `1–2+` vCPU and higher RAM as needed; default heap 65%), external HTTPS ingress (`allow_insecure_connections = false`), `AllowedHosts` includes the issuer, the generated Container Apps hostname and any explicitly configured additional hosts, explicit `Host` headers on `/health/live` and `/health/ready` probes, `IdentityPlatform__ExposeInternalEndpoints=false` (returns `404` on `/internal/*` at the app edge), `TrustedProxyCidrs=["10.42.0.0/23"]`, 1–4 replicas.
  - `Sankrav.Identity.Worker`: Configurable via `var.runtime_cpu.worker` (starting Consumption estimate `0.25` vCPU / `0.5Gi`, scalable to `1–2+` vCPU and higher RAM as needed; default heap 65%), no public ingress, `AllowedHosts=localhost;127.0.0.1`, explicit `Host: localhost` header on probes, 1–2 replicas.
  - `caj-id-migrate`: One-shot Container Apps Job running `deploy` (`migrate` + `apply-grants` + `verify-schema`) before Host/Worker rollouts.
  - `caj-id-switches`: Separate non-DDL Container Apps Job running `list-switches` / `set-switch` under `identity_host_runtime` (cannot run DDL or modify `identity_feature_switch_audits`), deriving the audit actor automatically from PostgreSQL `current_user` + `CONTAINER_APP_JOB_EXECUTION_NAME`.
  - `caj-id-bootstrap`: Separate one-time bootstrap job creating the 4 least-privilege roles (`identity_deployer`, `identity_host_runtime`, `identity_worker_runtime`, `identity_readonly_ops`) and transferring `public` schema ownership to `identity_deployer` (including PostgreSQL 16+ non-superuser `GRANT`/`REVOKE` membership handling, verified against PostgreSQL 17).
- **Database:** Isolated Azure Database for PostgreSQL Flexible Server (`17`, `B_Standard_B1ms`, 32 GiB storage) + `sankrav_identity` database inside a delegated private subnet (`public_network_access_enabled = false`) with private DNS (`privatelink.postgres.database.azure.com`) and enforced certificate-validated TLS (`DatabaseSslMode = VerifyFull`). Product databases are completely isolated and unreachable.
- **Least-Privilege Key Custody (5 User-Assigned Managed Identities + Secret-Scoped RBAC):**
  - Dedicated Azure Key Vault (`standard`, RBAC-enabled, purge protection, 90-day soft delete, `network_acls.default_action = "Deny"`, `bypass = "None"`, accessed privately via `azurerm_private_endpoint` on `snet-identity-pe` / `privatelink.vaultcore.azure.net`).
  - Five separate `azurerm_user_assigned_identity` resources created **before** Container Apps (`host`, `worker`, `migrations`, `bootstrap`, `ops`) with **secret-scoped** `Key Vault Secrets User` role assignments (`.../secrets/<name>`, never vault-wide):
    - `uami-sankrav-identity-host`: Host DB connection, health probe, account proof and delivery keys, active signing/encryption/Data Protection master keys (cannot read deployer, worker, or bootstrap secrets).
    - `uami-sankrav-identity-worker`: Worker DB connection, health probe, account delivery key, and explicit delivery provider secrets only (cannot read signing, encryption, DP master, or deployer/bootstrap secrets).
    - `uami-sankrav-identity-migrations`: Deployer DB connection only (cannot read signing/DP keys or bootstrap admin secrets).
    - `uami-sankrav-identity-ops`: Switch job reads only the runtime DB connection secret.
    - `uami-sankrav-identity-bootstrap`: Bootstrap admin DB connection + 4 role passwords only (used for one-time role provisioning, removable afterward).
  - During initial secret population, operators either run inside the VNet or temporarily supply `var.bootstrap_operator_ip_cidrs` (empty by default so `public_network_access_enabled = false` in steady state).
- **Network & Egress Controls (`nsg-identity-apps`):**
  - Allows outbound TCP to PostgreSQL subnet (`10.42.2.0/24:5432`), Private Endpoints subnet (`10.42.3.0/24:443`), `AzureActiveDirectory:443`, `AzureMonitor:443`, `AzureContainerRegistry:443`, MicrosoftContainerRegistry, AzureFrontDoor.FirstParty and regional Storage over HTTPS, and platform DNS on TCP/UDP port 53. Only the Worker subnet can use `var.approved_egress_cidrs` over HTTPS. This list starts empty. Priority 4000 denies all other `Internet` outbound.
  - *Verification note:* The following Azure platform behaviours have not yet been verified against a live subscription and must be confirmed on the first `tofu plan`/`apply` in the approved Azure test subscription:
    1. Secret-scoped RBAC role assignments created before the target secrets exist, and whether per-secret `Key Vault Secrets User` permits `GetPropertiesOfSecretVersionsAsync` (used by metadata-only readiness probes; fails closed if denied).
    2. Key Vault private endpoint resolution and Container Apps platform egress requirements under `nsg-identity-apps`.
    3. Fresh-database `public` schema and database ownership under Azure PostgreSQL Flexible Server's `azure_pg_admin` role during `bootstrap-roles` (locally verified on PostgreSQL 17 with a non-superuser `CREATEROLE` database owner across initial bootstrap and password-rotation reruns, with rollback on any PostgreSQL warning).
- **Telemetry & Logs:** Redacted console logs and container metrics ship natively to `azurerm_log_analytics_workspace`. OpenTelemetry traces/metrics export via OTLP when `var.otlp_endpoint` is configured (empty by default until an internal OTLP collector is deployed).
- **OpenTofu State:** Remote encrypted `backend "azurerm" {}`; never store Postgres admin passwords in local state.

## Deployment inputs and remaining verification

The workload profile uses a delegated subnet and the [documented platform dependencies](https://learn.microsoft.com/en-us/azure/container-apps/firewall-integration).
Host and jobs use 10.42.0.0/23. Worker uses an internal-only Container Apps environment on 10.42.4.0/23 with an internal load balancer.
The shared NSG permits provider CIDRs only from the Worker subnet and explicitly permits platform DNS.
The shared infrastructure destinations remain reachable from both environments. Verify the actual egress paths
with live DNS, registry pulls and service endpoints before enabling a provider.
Supply an existing regional RBAC-mode registry, its login server and digest-pinned images. Each workload has its own
pull identity. Provide a Host image with the approved breach list at the configured absolute path.
By default the issuer uses the Container Apps HTTPS hostname. Set `issuer_dns_zone` with a custom issuer. The definitions create the CNAME and verification TXT records,
the hostname and an Azure-managed certificate. After issuance, `azapi_update_resource.issuer_tls` explicitly
sets the Host ingress binding to `SniEnabled` with that managed certificate ID. AzureRM registers the
hostname and leaves those two fields to AzAPI. The binding ignores casing differences in ARM IDs.
The Host owns the entire custom domain list. Keep inline secrets out of the Host definition because the
binding update reads and rewrites the app. The plan test checks that the Host has no inline secrets.
Before binding, OpenTofu registers a [destroy action](https://github.com/Azure/terraform-provider-azapi/blob/v2.14.0/docs/resources/resource_action.md).
On rotation, removal or teardown it clears the custom domains with an ingress
[PATCH](https://learn.microsoft.com/en-us/rest/api/resource-manager/containerapps/container-apps/update?view=rest-resource-manager-containerapps-2025-07-01)
before deleting the certificate. The PATCH shares the Host’s static ingress settings, including HTTPS-only
external access, target port 8080, auto transport and 100% traffic to the latest revision. Pair hostname
and certificate replacements and check the saved plan. A hostname-preserving unbind remains unverified.
Treat issuer rotation as a traffic cutover. See the [runbook](runbook.md#custom-issuer-and-remote-soak-verification).
Verify the certificate ID, SNI handshake and discovery document before registering clients. A mocked plan can
check the requested configuration but cannot verify Azure issuance or TLS. The generated hostname remains allowed for health and diagnostics.
Host scales on HTTP concurrency and Worker on CPU. Verify both rules under load. Local validation of the definitions
does not verify Azure provisioning, per-secret access or ingress. Budget and operations reviews are still open.

## Indicative Monthly Cost (Test Environment, Central India)

| Resource | SKU / Sizing | Estimated Monthly USD |
|---|---|---:|
| PostgreSQL Flexible Server (`sankrav_identity`) | `B_Standard_B1ms`, 32 GiB, 14-day backup | ~$18–25 |
| Container Apps (`host` + `worker` + 3 manual jobs) | 0.25 vCPU / 0.5Gi Azure floor | ~$16–26 |
| Azure Key Vault + Private Endpoint | Standard, RBAC + Private DNS | ~$8–12 |
| Log Analytics | PerGB2018, 30-day retention, redacted logs | ~$3–8 |
| **Total (Test)** | | **~$45–71 / month (historical estimate)** |

The historical estimate excludes the new Worker environment and any Dedicated nodes. Reprice the selected
resources, diagnostic ingestion, monitoring and network costs before approval. Supply the alert action group ID.

## Preconditions Before Provisioning

1. Operations review and sign-off on this proposal, cost estimate, and the initial test sizes. Revisit sizing after the deployed load test.
2. Approval of environment DNS (`accounts-test.sankrav.com` / `accounts.sankrav.com`).
3. Azure subscription, Entra tenant ID, remote state backend, and approved email/SMS provider CIDRs supplied to `infra/tofu/` variables (never committed).
