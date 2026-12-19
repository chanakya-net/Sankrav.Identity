# Stage 2 (P04) Verification & Performance Evidence

**Date:** 19 December 2026  
**Scope:** Local verification on macOS ARM64 + OrbStack Linux ARM64 containers (`.NET SDK 11.0.101`, `postgres:17-alpine`, `OpenIddict 7.10.1`, `EF Core 11.0.1`, `Npgsql 11.0.0`, `WolverineFx 6.66.1`, `ErrorOr 2.1.1`).  
**Migrations:** Split into Migration 1 `20261218193537_Baseline` (pure library tables: ASP.NET Core Identity, OpenIddict, Data Protection) and Migration 2 `20261218193547_PlatformTables` (Stage 2 feature switches, audit, key references, delivery outbox).  
**Status distinction:** Locally verified (all automated tests, coverage, container limits, HTTPS proxy, 1,000,000-user volume seed & execution plans, post-hardening 5-minute/300s soak & latency/throughput benchmarks, rewritten restore/rollback/drop-recreate rehearsals, live Mailpit + SMS simulator delivery). GitHub Actions CI run, Azure test environment provisioning/apply, full 8-hour soak in the deployed test environment, physical mobile device trust, and second-operator runbook walk-through remain pending external execution/approval.

## Correction after the P04 review

The figures below describe the original Stage 2 build. The old coverage filter missed EF migration scaffolds.
The reported 94.7% includes generated code and is withdrawn as handwritten coverage. The original suite did not
assert all listed budgets or validate contract contents. See [review results, failures and follow-up](platform-review/README.md)
for the new measurements on the Stage 3 branch. Both stage exits remain open. Track resource growth across comparable builds and explain changes, including failed runs. The local profile can be resized with a recorded baseline.

## 1. Test Suite & Code Coverage (>= 90% Target)

- **Total automated tests:** 92 passed, 0 failed, 0 skipped (6 test assemblies: 5 unit test suites + 1 Docker PostgreSQL integration test suite, including PostgreSQL 17 non-superuser `CREATEROLE` role-bootstrap verification).
- **Build & analyzers:** `dotnet build Sankrav.Identity.slnx --configuration Release` — 0 warnings, 0 errors (`TreatWarningsAsErrors`, `AnalysisLevel=latest-recommended`, `IB1001–IB1006`).
- **Cobertura line coverage (`scripts/quality/check-coverage.py`):**

| Assembly | Covered / Total Lines | Coverage |
|---|---:|---:|
| `Sankrav.Identity.Domain` | 286 / 286 | 100.0% |
| `Sankrav.Identity.Application` | 224 / 224 | 100.0% |
| `Sankrav.Identity.Contracts` | 32 / 32 | 100.0% |
| `Sankrav.Identity.Migrations` | 2,609 / 2,734 | 95.4% |
| `Sankrav.Identity.Worker` | 141 / 149 | 94.6% |
| `Sankrav.Identity.Infrastructure` | 1,253 / 1,343 | 93.3% |
| `Sankrav.Identity.Host` | 779 / 856 | 91.0% |
| **Historical total including generated migrations** | **5,324 / 5,624** | **94.7%** |

## 2. Spec §13.4 Six Evidence Items

1. **Query budgets (`docs/query-budgets.md`, `QueryBudgets`):** All operations met their exact round-trip budgets counted via a real EF Core `DbCommandInterceptor` (no manual wrapper counters): `Liveness=0`, `Discovery=0`, `ReadinessUncached=1`, `ReadinessCached=0`, `DeliverySinkSend=1`, `DeliverySinkList=1`, `FeatureSwitchList=1`, `FeatureSwitchUpdate=2`, `SeedBatchTotal=4`. Seeded over-budget test confirmed failure (`QueryBudgetExceededException`).
2. **Execution plans (`ExecutionPlanHarnessTests` + 1,000,000-user local volume run):**
   - Automated integration test verifies index-backed lookups and seeded Seq Scan rejection on a 5,000-row Testcontainers sample on every test run.
   - **Full 1,000,000-user local PostgreSQL 17 run (`seed-volume --accounts 1000000`):** Seeded `1,000,000` synthetic accounts (batched 50,000 × 20 + `ANALYZE`) in **10.74s** (`1,000,003` total rows; `229 MB` table / `166 MB` indexes / `395 MB` total). Real `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` plans executed as `identity_host_runtime`:
     - Readiness presence check (`__EFMigrationsHistory`): `Limit -> Index Only Scan` — **0.027 ms** execution, 2 shared blocks.
     - `AspNetUsers` lookup by `NormalizedUserName` (`1,000,003` rows): `Index Scan` — **0.039 ms** execution, 4 shared hits / 0 reads.
     - `AspNetUsers` lookup by `NormalizedEmail` (`1,000,003` rows): `Index Scan` — **0.055 ms** execution, 3 hits / 1 read.
     - Feature switch list (4 rows): `Sort -> Seq Scan` — **0.081 ms** execution.
     - Seeded unindexed violation (`display_name` on `1,000,003` rows): `Gather -> Seq Scan(AspNetUsers)` — **32.503 ms** execution, **29,311 shared blocks** (833× slower than indexed lookup; rejected by `ExecutionPlanAnalyzer`).
3. **Latency & throughput (500 requests each, hardened Linux ARM64 Docker containers backed by the 1,000,003-row PostgreSQL database):**

| Endpoint | Median (ms) | p95 (ms) | p99 (ms) | Throughput (req/s) |
|---|---:|---:|---:|---:|
| Discovery (`/.well-known/openid-configuration`) | 0.671 | 1.030 | 1.708 | 1,368.01 |
| Host Readiness (`/health/ready`) | 0.601 | 0.717 | 1.058 | 1,648.14 |
| Worker Readiness (`/health/ready`) | 0.590 | 0.691 | 1.457 | 1,627.37 |

4. **Allocations & steady-state container memory (untrimmed Release, pre-generated Wolverine handlers, compiled EF Core model, `DOTNET_gcServer=0`, `DOTNET_GCConserveMemory=5`, `DOTNET_GCHeapHardLimit` `64 MiB` Host / `32 MiB` Worker):**
   - `LogEventRedactor.ScrubText` (clean path): **0 B/op** (`0.96 µs/op`, gate limit `0 B/op`)
   - `SecurityHeadersMiddleware.ApplyHeaders`: **0 B/op** (gate limit `1,024 B/op`)
   - **Pre-hardening A/B comparison (Runtime EF model vs Compiled EF model):**

| Measure | Runtime EF Model (Control) | Compiled EF Model (`UseModel`) | Delta | Budget |
|---|---:|---:|---:|---:|
| Host cold startup → `/health/ready` | 955.5 ms | **690.5 ms** | **-265.0 ms (-27.7%)** | — |
| Host RSS at rest | 103.20 MiB | **91.95 MiB** | **-11.25 MiB (-10.9%)** | 256 MiB |
| Host RSS after EF load | 117.70 MiB | **106.50 MiB** | **-11.20 MiB (-9.5%)** | 256 MiB |
| Worker RSS at rest | 96.54 MiB | **70.50 MiB** | **-26.04 MiB (-27.0%)** | 128 MiB |
| Worker RSS after load | 112.60 MiB | **72.45 MiB** | **-40.15 MiB (-35.7%)** | 128 MiB |
| EF query (`/internal/platform/switches`) p50 / p95 / rps | 1.224 / 1.384 ms · 802.3 rps | **1.173 / 1.364 ms · 850.9 rps** | **-4.2% p50 · +6.1% rps** | 1 DB cmd |

   - **Post-security-hardening + OpenTelemetry + live delivery RSS (`0x4000000` 64 MiB Host / `0x2000000` 32 MiB Worker GC heap limits, MailKit removed in favor of BCL `SmtpClient` for local Mailpit):**
     - Host: **`110.2 MiB` at rest / `121.4 MiB` peak across 5-minute soak** (`47.4%` of `256 MiB` Compose cap; `OOMKilled=false`, `Restarts=0`).
     - Worker: **`95.8 MiB` at rest / `104.8 MiB` peak across 5-minute soak** (`81.9%` of `128 MiB` Compose cap, ~23.2 MiB headroom; `109.7 MiB` after live Mailpit + SMS burst, ~18.3 MiB headroom — flagged in `docs/azure-proposal.md` alongside the Azure `0.5Gi` platform floor for explicit owner decision).
5. **Soak run (`scripts/perf/load-soak.py --requests 500 --soak-seconds 300`, 5-minute local soak inside `256m` / `128m` container limits against 1,000,003-row DB):**
   - **72 periodic RSS samples** over 300 seconds (~6,930 HTTP requests + continuous Worker outbox polling); both containers stayed `OOMKilled=false`, `Restarts=0`.
   - Host RSS: `110.2 MiB` at rest -> bounded GC sawtooth **`110.5–121.4 MiB`** (final `119.3 MiB`, **peak 121.4 / 256 MiB**, zero growth trend).
   - Worker RSS: `95.8 MiB` at rest -> bounded GC sawtooth **`95.71–104.8 MiB`** (final `104.1 MiB`, **peak 104.8 / 128 MiB**, zero growth trend).
   - Note: Full 8-hour soak (`--soak-seconds 28800`) remains pending on demand in the deployed test environment.
6. **Pipeline gates (`.github/workflows/build.yml`, `.github/workflows/agent-rules.yml`):** Workflow has not yet been run on GitHub (Stage 2 working tree uncommitted; CI run and remaining CI gate additions remain open pending commit and owner scheduling).

## 3. Operational Rehearsals & Security Hardening Verification (Local, Freshly Recorded)

- **Constrained Local HTTPS (`scripts/dev/setup-local-https.sh` + Caddy):** Verified `https://accounts.sankrav.test:8443/.well-known/openid-configuration` over TLS with constrained local CA (`X509v3 Name Constraints: critical`, permitted `.sankrav.test`, `localhost`, `127.0.0.1`; 90d CA / 30d leaf). Verified HSTS (`Strict-Transport-Security`), pinned issuer, `404` on removed `/.well-known/openiddict-internal-disabled`, `404` on `/internal/*` at Caddy edge, and minimal `/health/ready` (`{"status":"ready","component":"host"}`).
- **Internal Auth, Secret Isolation, Outbox Locking & Worker Delivery (Compose):** Verified `401` on unauthenticated direct `/internal/*`, `404` when `ExposeInternalEndpoints=false`, real `AllowedHosts` filtering (`400` on spoofed `Host`), POSIX `0600` on split secret volumes (`worker-secrets.json` excludes signing/encryption/DP keys), `400` relay block on disallowed external email (`victim@external.example`) and SMS (`+919999999999`), `FOR UPDATE SKIP LOCKED` + poison-message attempt counting in `DeliveryOutboxProcessor`, non-DDL audited CLI switch toggling (`set-switch sms_delivery false --reason "..."` as `identity_host_runtime` deriving `job:identity_host_runtime@ops-exec-live-1`), and live Worker delivery to Mailpit (`http://127.0.0.1:8125`) and SMS simulator (`http://127.0.0.1:8190`).
- **Rewritten Authenticated Backup & Cryptographic Key-Ring Restore (`scripts/ops/restore-rehearsal.sh`):**
  - Verified rejection when `IDENTITY_KEY_BACKUP_PASSPHRASE` is missing or equal to `IDENTITY_BACKUP_PASSPHRASE`.
  - Passed full restore rehearsal in **6s**: PBKDF2-200k HMAC-SHA256 verified, `Baseline == Restored` (`migration=20261218193547_PlatformTables`), independent encrypted secret-store backup/recovery into a `0600`-permissioned isolated Docker volume (never world-readable, never mounting live volume), isolated restored Host `/health/ready == 200`, **and pre-backup Data Protection canary decrypted back to original plaintext on the isolated restored Host**.
- **Rewritten N+1 Deployment Rollback (`scripts/ops/rollback-rehearsal.sh`):**
  - Passed end-to-end: applied real forward-compatible N+1 additive column + migration history entry, verified Release N remained ready (`200`), failing N+2 release blocked (`503`), fresh rolled-back Release N passed readiness (`200`) against N+1 schema left in place, **and verified zero schema/history residue left in the local DB (`rehearsal_note` count = 0, fake migration row count = 0)**.
- **Drop-and-recreate (`scripts/dev/drop-recreate-db.sh`):** Passed cleanly using `ASPNETCORE_ENVIRONMENT=Local`, `IDENTITY_ALLOW_DESTRUCTIVE_COMMANDS=true`, and `Sankrav.Identity.Migrations.dll apply-grants`.
