# Sankrav Identity — Azure Test Environment Proposal

**Status:** Proposed design for operations and cost review before provisioning (Stage 2, Task 17).  
**Availability targets:** Explicitly deferred until the production Azure deployment design (Spec §§13.4, 14).

## Platform Sizing Decision Required (Spec §13.4)

Azure Container Apps does **not** support `0.25Gi` or `0.125Gi` memory allocations for `0.25` vCPU — the platform minimum is **`0.5Gi` (`512 MiB`)** per container.
- Consequently, the Spec §13.4 container memory budgets (`256 MiB` Host / `128 MiB` Worker) are enforced as hard OS container caps in local Docker Compose (`mem_limit`), while in Azure Container Apps the OS container cap is `0.5Gi` and only the managed GC heap remains capped (`DOTNET_GCHeapHardLimit`: `64 MiB` Host / `32 MiB` Worker).
- In addition, post-OTel/delivery Worker resident memory in local Compose is **`97.1 MiB` at rest / `109.7 MiB` after delivery** (`85.7%` of `128 MiB`, ~18 MiB headroom). Operations/owner sign-off is required on accepting the Azure `0.5Gi` platform floor (or choosing a different compute host) before provisioning.

## Architecture (`infra/tofu/main.tf`)

- **Dedicated Container Apps & Jobs:**
  - `Sankrav.Identity.Host`: `0.25` vCPU / `0.5Gi` Azure minimum (`DOTNET_GCHeapHardLimit=0x4000000`, 64 MiB), external HTTPS ingress (`allow_insecure_connections = false`), `AllowedHosts` pinned to the environment issuer host, explicit `Host` headers on `/health/live` and `/health/ready` probes, `IdentityPlatform__ExposeInternalEndpoints=false` (returns `404` on `/internal/*` at the app edge), `TrustedProxyCidrs=["10.42.0.0/23"]`, 1–4 replicas.
  - `Sankrav.Identity.Worker`: `0.25` vCPU / `0.5Gi` Azure minimum (`DOTNET_GCHeapHardLimit=0x2000000`, 32 MiB), no public ingress, `AllowedHosts=localhost;127.0.0.1`, explicit `Host: localhost` header on probes, 1–2 replicas.
  - `caj-sankrav-identity-migrate`: One-shot Container Apps Job running `deploy` (`migrate` + `apply-grants` + `verify-schema`) before Host/Worker rollouts.
  - `caj-sankrav-identity-ops-switches`: Separate non-DDL Container Apps Job running `list-switches` / `set-switch` under `identity_host_runtime` (cannot run DDL or modify `identity_feature_switch_audits`), deriving the audit actor automatically from PostgreSQL `current_user` + `CONTAINER_APP_JOB_EXECUTION_NAME`.
  - `caj-sankrav-identity-bootstrap-roles`: Separate one-time bootstrap job creating the 4 least-privilege roles (`identity_deployer`, `identity_host_runtime`, `identity_worker_runtime`, `identity_readonly_ops`) and transferring `public` schema ownership to `identity_deployer` (including PostgreSQL 16+ non-superuser `GRANT`/`REVOKE` membership handling, verified against PostgreSQL 17).
- **Database:** Isolated Azure Database for PostgreSQL Flexible Server (`17`, `B_Standard_B1ms`, 32 GiB storage) + `sankrav_identity` database inside a delegated private subnet (`public_network_access_enabled = false`) with private DNS (`privatelink.postgres.database.azure.com`) and enforced certificate-validated TLS (`DatabaseSslMode = VerifyFull`). Product databases are completely isolated and unreachable.
- **Least-Privilege Key Custody (4 User-Assigned Managed Identities + Secret-Scoped RBAC):**
  - Dedicated Azure Key Vault (`standard`, RBAC-enabled, purge protection, 90-day soft delete, `network_acls.default_action = "Deny"`, `bypass = "None"`, accessed privately via `azurerm_private_endpoint` on `snet-identity-pe` / `privatelink.vaultcore.azure.net`).
  - Four separate `azurerm_user_assigned_identity` resources created **before** Container Apps (`host`, `worker`, `migrations`, `bootstrap`) with **secret-scoped** `Key Vault Secrets User` role assignments (`.../secrets/<name>`, never vault-wide):
    - `uami-sankrav-identity-host`: Host DB connection, health probe, active signing/encryption/Data Protection master keys (cannot read deployer, worker, or bootstrap secrets).
    - `uami-sankrav-identity-worker`: Worker DB connection, health probe, and explicit delivery provider secrets only (cannot read signing, encryption, DP master, or deployer/bootstrap secrets).
    - `uami-sankrav-identity-migrations`: Deployer DB connection only (cannot read signing/DP keys or bootstrap admin secrets).
    - `uami-sankrav-identity-bootstrap`: Bootstrap admin DB connection + 4 role passwords only (used for one-time role provisioning, removable afterward).
  - During initial secret population, operators either run inside the VNet or temporarily supply `var.bootstrap_operator_ip_cidrs` (empty by default so `public_network_access_enabled = false` in steady state).
- **Network & Egress Controls (`nsg-identity-apps`):**
  - Allows outbound TCP ONLY to PostgreSQL subnet (`10.42.2.0/24:5432`), Private Endpoints subnet (`10.42.3.0/24:443`), `AzureActiveDirectory:443`, `AzureMonitor:443`, `AzureContainerRegistry:443`, and any explicitly supplied `var.approved_egress_cidrs` (empty by default until email/SMS providers are approved). Priority 4000 denies all other `Internet` outbound.
  - *Verification note:* The following Azure platform behaviours have not yet been verified against a live subscription and must be confirmed on the first `tofu plan`/`apply` in the approved Azure test subscription:
    1. Secret-scoped RBAC role assignments created before the target secrets exist, and whether per-secret `Key Vault Secrets User` permits `GetPropertiesOfSecretVersionsAsync` (used by metadata-only readiness probes; fails closed if denied).
    2. Key Vault private endpoint resolution and Container Apps platform egress requirements under `nsg-identity-apps`.
    3. Fresh-database `public` schema and database ownership under Azure PostgreSQL Flexible Server's `azure_pg_admin` role during `bootstrap-roles` (locally verified on PostgreSQL 17 with a non-superuser `CREATEROLE` database owner across initial bootstrap and password-rotation reruns, with rollback on any PostgreSQL warning).
- **Telemetry & Logs:** Structured redacted JSON stdout logs and container metrics ship natively to `azurerm_log_analytics_workspace`. OpenTelemetry traces/metrics export via OTLP when `var.otlp_endpoint` is configured (empty by default until an internal OTLP collector is deployed).
- **OpenTofu State:** Remote encrypted `backend "azurerm" {}`; never store Postgres admin passwords in local state.

## Indicative Monthly Cost (Test Environment, Central India)

| Resource | SKU / Sizing | Estimated Monthly USD |
|---|---|---:|
| PostgreSQL Flexible Server (`sankrav_identity`) | `B_Standard_B1ms`, 32 GiB, 14-day backup | ~$18–25 |
| Container Apps (`host` + `worker` + 2 manual jobs) | 0.25 vCPU / 0.5Gi Azure floor | ~$16–26 |
| Azure Key Vault + Private Endpoint | Standard, RBAC + Private DNS | ~$8–12 |
| Log Analytics | PerGB2018, 30-day retention, redacted logs | ~$3–8 |
| **Total (Test)** | | **~$45–71 / month** |

## Preconditions Before Provisioning

1. Operations review and sign-off on this proposal, cost estimate, and the Azure `0.5Gi` platform floor vs. 256/128 MiB process budgets.
2. Approval of environment DNS (`accounts-test.sankrav.com` / `accounts.sankrav.com`).
3. Azure subscription, Entra tenant ID, remote state backend, and approved email/SMS provider CIDRs supplied to `infra/tofu/` variables (never committed).
