# Sankrav Identity agent handoff

For the current platform implementation, see [completion evidence](docs/evidence/platform-completion/README.md) and the [deployment runbook](docs/platform-completion-runbook.md). The stage records below describe earlier checkpoints.

**20 December 2026 · Phase 1 Stage 6 Sessions, Status, Events and Logout is implemented locally on `feat/phase-1-stage-6-sessions-status-events-logout` (branched from `main` `347a000`). Stage exit is open.**

Stage 2 merged through [PR #1](https://github.com/chanakya-net/Sankrav.Identity/pull/1) at `899ce40`, Stage 3 merged through PR #2 at `ed7c6c6`, Stage 4 merged at `1bbcebd`, and Stage 5 merged through PR #4 at `347a000`. Stage 6 implements durable session lifecycle enforcement (immutable revocation/absolute-expiry trigger, 37-day tombstones, browser `/connect/logout` with registered post-logout redirect validation and origin-product exclusion), the read-only batch Status API (`POST /api/v1/status`, 1 DB trip, 0 writes, uniform `{active:false}`, concurrency shedding `503` + `Retry-After: 1`), the caller-scoped Product Signals API (`POST /api/v1/signals`, idempotent receipts, monotonic `protected_history` trigger), keyset-paginated streaming Snapshot reconciliation (`GET /api/v1/snapshot`), caller-scoped backend session termination (`POST /api/v1/sessions/terminate`), transactional gap-free per-product event outbox with `LISTEN`/`NOTIFY` + 5s fallback Worker delivery (`sankrav-events+jwt` batches up to 100 and RFC `logout+jwt` back-channel logout, exact 2-trip DB cycle, priority-first revocations, per-product fault isolation & backoff/quarantine, lag alerting, chunked `ctid` cleanup), dedicated rotatable/deniable event signing keys (`GET /.well-known/event-jwks`, zero OIDC keys in worker secrets), account disable/enable/close/contact-verification-withdrawal admin endpoints, and CLI/admin outbox replay & delivery pause controls.

Read [Stage 6 local evidence and remaining checks](docs/evidence/sessions-events-logout/README.md) and [query budgets](docs/query-budgets.md) before continuing. Local Stage 6 verification passed `Release` build (0 warnings, 0 errors), **349/349 .NET tests** (plus 29/29 Python perf tests and 11/11 OpenTofu mock tests), **91.8% total coverage** (`>= 90.5%` every production assembly: Application `97.1%`, Contracts `100.0%`, Domain `98.1%`, Host `90.5%`, Infrastructure `90.8%`, Migrations `91.4%`, Worker `92.2%`), all 13 allocation gates (`Stage6StatusBatch10Json` `5,472 B/op`, `Stage6EventEnvelopeSign1` `3,280 B/op`, `Stage6EventEnvelopeSign100` `89,308 B/op`, `Stage6LogoutTokenSign` `2,928 B/op`), 10 archived PostgreSQL execution plans (0 Seq Scans), and live Docker HTTPS edge Status load & memory soak (`scripts/perf/stage6-load-soak.py`: batch 10 at `5,179 req/s` / `51,789 bindings/s`, p95 `4.58 ms`, p99 `11.62 ms`, `identity-host` `118.7 -> 146.8 MiB / 256 MiB`, `identity-worker` `104.5 -> 104.4 MiB / 128 MiB`). Independent security review, live Retail/Garage consumer integration, deployed Azure 8h soak, and hosted CI remain open.

Read [Stage 5 local evidence](docs/evidence/account-portal/README.md) for prior Stage 5 context.

Read [Stage 4 local evidence](docs/evidence/oidc-server/README.md) for prior Stage 4 context.

Read the [Stage 3 plan](docs/account-core-plan.md) and [Stage 3 local evidence](docs/evidence/account-core/README.md) for prior Stage 3 context. The Stage 2 measurements below are historical.

The private Identity repository, IntelliBill-aligned Clean Architecture solution (`WolverineFx` + `ErrorOr` + `FluentValidation`), Host, Worker, deployment-only Migrations + split Baseline/PlatformTables schema, least-privilege PostgreSQL roles, secret store & rotatable encrypted Data Protection key ring, security headers/HSTS/antiforgery/redaction, OpenTelemetry OTLP wiring, Worker `SKIP LOCKED` outbox delivery (Mailpit + SMS simulator), non-DDL audited CLI switch management, Docker Compose + constrained local HTTPS stack, hardened OpenTofu definitions, and unit/integration/benchmark suites (92 tests, historical coverage since corrected) are in place and locally verified.
Azure test provisioning, device trust and owner reviews remain open.
Start with the current checkout and plans. This document records the session as of the date above.

## Current local verification

The [sixth platform review](docs/evidence/platform-review/sixth-review.md) records the latest local checks.
The Release build and 183 .NET tests passed with 94.4% line coverage. All 35 Python and 11 mocked OpenTofu
tests passed. The [issuer runbook](docs/runbook.md#custom-issuer-and-remote-soak-verification) covers the
saved-plan guard and two-step state upgrade. Verify live hostname preservation before relaxing the paired
replacement procedure. Track growth over consistent workloads and keep failed measurements.
The [fifth review](docs/evidence/platform-review/fifth-review.md) flagged +20.911 MiB Host growth and
recorded −3.037 MiB on the warm repeat.
The Worker still touched the 128 MiB cgroup limit in the latest short runs. Azure uses a configurable 65% managed
heap by default and its sizes remain flexible. Live Azure deployment, secret rotation, physical device trust,
hosted CI, owner reviews and the deployed eight-hour soak remain open.

## First platform review follow-up

Read the [P04 review evidence](docs/evidence/platform-review/README.md) before using the older numbers below.
The original coverage filter included generated migrations. The first new 60-second run failed the Worker growth
check with 18.816 MiB fitted growth against a 16 MiB threshold. Keep failed runs alongside later results.
Track and explain growth across releases, retaining failed samples and their context. The new 16 MiB trend flag is advisory.
Local 256/128 MiB limits are reproducible regression baselines. The owner permits larger Azure configurations,
including 1 or 2 vCPUs with more RAM, as justified by measurement. See the [Azure sizing proposal](docs/azure-proposal.md).
The local follow-up passed 134 tests with 93.4% coverage after excluding generated migration code.
The 300-second warm run recorded +2.56 MiB Worker growth, with continued cgroup pressure. See linked samples.
Azure provisioning, deployed soak, physical devices and independent reviews are still open.

## Where to work

The active workspace is **`/Users/chanakya/projects/sankrav.identity`**.
It groups three independent Git working trees and local reference material. Run Git inside the intended repository.
A fresh clone of Identity alone does not include the sibling folders.

| Path relative to the workspace | Purpose |
| --- | --- |
| `Sankrav.Identity/` | [Private Identity repository](https://github.com/chanakya-net/Sankrav.Identity). Do Phase 1 work here |
| `Sankrav.Retail/` | [Retail](https://github.com/chanakya-net/Sankrav.Retail), called IntelliBill or R in the documents. Reference during Phase 1 |
| `Sankrav.Garage/` | [Garage](https://github.com/chanakya-net/Sankrav.Garage), called G in the documents. Reference during Phase 1 |
| `sankrav-identity-specification.md` | Overall scope, decisions, acceptance cases, security and performance requirements |
| `phases/` | Phase index, phase specifications and per-stage design documents |
| `phase-1-stage-1/` | Disposable experiments, reusable contract candidates, test kit and recorded measurements |
| `AGENT_HANDOFF.md` | Local shortcut to this file in `Sankrav.Identity/`. Edit the repository copy |

The original specification, phases and lab are in `/Users/chanakya/Desktop/Sankrav-Common`.
All 225 files were copied into the workspace and verified. They are independent copies.
Compare revisions if the user changes the originals. Avoid silently overwriting later edits.
Original product checkouts remain at `/Users/chanakya/projects/intelibill` and
`/Users/chanakya/projects/Sankrav.Garage`. The workspace clones came from GitHub main and exclude local edits.
At setup their commits were `dcf1cbec5` and `2a4f240`. The initial Identity README commit was `0035a27`.

```sh
cd /Users/chanakya/projects/sankrav.identity/Sankrav.Identity
git status --short --branch
git remote -v
git log -3 --oneline
dotnet --version
codegraph status
bash scripts/agents/check-agent-rules.sh
python3 scripts/quality/check-limits.py
```

CodeGraph was initialized locally with `codegraph init -i`. Its ignored index is per checkout.
Use the Identity project path for lookups. Use `gh` for GitHub work.

## What to read before implementation

Paths below are relative to the workspace unless marked otherwise.

1. Read `sankrav-identity-specification.md`, especially §§3.1, 9–14 and the §13.4 evidence requirements.
2. Read `phases/README.md` and `phases/phase-1-identity-service/spec-plan.md`.
3. Under `phases/phase-1-identity-service/stages/`, review `stage-1-library-validation-and-contracts/`,
   then `stage-2-platform-and-environments/` and `stage-3-account-core/`. Each has `hld.md`, `sequence-diagram.md` and `implementation-plan.md`.
   The phase specification provides the requirements. Recheck the latest version before making changes.
4. Read `phase-1-stage-1/README.md`, `evidence/gap-register.md`, `evidence/threat-review.md` and
   `PERFORMANCE.md` within the lab. The performance guide contains the detailed experiment sequence and reproduction steps.
5. In Identity, follow [AGENTS.md](AGENTS.md), [build rules](README.md),
   [maintainability](.agents/rules/maintainability.md) and [review](.agents/rules/review.md).

## Architecture and sequence

Identity authenticates a person through a dedicated account origin, with a server-rendered account UI and OIDC.
Retail and Garage retain separate authorization, permissions, memberships, data and product sessions.
Sign-in alone grants no business access. Do not link businesses automatically or share product databases or secrets.
Use a stable subject per issuer and distinct sessions. Preserve device-only and everywhere sign-out.
The current clean-start assumption allows database recreation before the first real customer. Revisit it if that changes.

Phase 1 stages cover validation and contracts, platform, account core, OIDC and clients, portal and MFA,
sessions and logout, then recovery and operations. Phase 2 (`phases/phase-2-retail-migration/`) and
Phase 3 (`phases/phase-3-garage-migration/`) can proceed in parallel after Identity.
Phase 4 (`phases/phase-4-cross-product/`) verifies both products together. Garage is proposed for first rollout.

## Stage 1 results and limits

All paths in this section are under `phase-1-stage-1/`.

- P02 retained ASP.NET Core Identity and OpenIddict for review. The lab exercised phone OTP without email/password,
  authenticator and single-use recovery, native PKCE, stable subject, session/revision claims, custom back-channel
  logout with replay rejection and fresh authentication after shared-device logout.
- `quarantine/Spike/` and `quarantine/android/` are throwaway demonstrations. Build the real service from scratch.
  Android 16 used an emulator and local link selection. Public App Links, physical device proof and Apple testing remain open.
- P03 produced `contracts/`, `contracts/v1/`, `conformance/`, `dist/Sankrav-Identity-v1-kit.zip` and
  `dist/Sankrav.Identity.Contracts.1.0.0.nupkg`. All 24 schemas and 74 expected decisions passed,
  including standalone kit and HTTP checks. The intentionally weak validator failed 65 cases as expected.
  Review the compatibility matrix, stale cases and key rotation evidence before adopting the contracts.
- Architecture and operations review of P02 and hosting, security review of proof and threat rules, and
  Retail and Garage contract acceptance are still pending. Record their decisions before declaring Stage 1 closed.
  GitHub hosts Identity. Confirm the CI choice and formal Stage 2 entry conditions with the owner.
- `bash scripts/verify.sh` rebuilds and refreshes evidence. `bash scripts/verify.sh --spike` also needs Docker,
  PostgreSQL and Playwright. Preserve historical reports before rerunning. The benchmark scripts share local ports.

## Performance handoff

These are synthetic sequential measurements. Three paired macOS arm64 trials each used five warmups
and 100 timed cookie flows per build. Working set is the median after load. Latencies pool 300 samples per endpoint.

| Measure | Original | Paired control | Tuned macOS | Linux ARM64 tuned, one trial | Goal |
| --- | ---: | ---: | ---: | ---: | ---: |
| Working set | 208.02 MiB | 210.28 MiB | 125.05 MiB | 156.98 MiB | About 150 MiB |
| Authorization p95 | 11.61 ms | 11.26 ms | 7.15 ms | 4.44 ms | Under 8 ms |
| Redemption p95 | 24.59 ms | 23.99 ms | 16.23 ms | 10.63 ms | About 18 ms |

Mac throughput rose from 29.08 to 44.89 flows/s. Authorization p99 rose from 14.07 to 16.09 ms.
A separate acceptance run missed both latency goals at 8.86 and 21.78 ms. Linux exceeded 150 MiB by 6.98 MiB.
Cached validation stayed at 46.75 µs and 6,993 allocated bytes per result. Recheck raw evidence without overwriting it.

```sh
cd /Users/chanakya/projects/sankrav.identity/phase-1-stage-1
python3 scripts/check-performance.py --require-targets
python3 scripts/check-performance.py --linux
```

Start untrimmed. Measure separate seeding, a slim host, workstation GC, bounded pools, auto-prepare,
compiled EF model and source generation individually. Partial trimming required preserving assemblies and still
raised IL2026 and IL2104 warnings. The untrimmed tuned fallback measured 179.88 MiB.
Treat the lab heap cap, encryption change and callback-dependent batched writes as experiments.
Preserve signing, redirect validation, single-use redemption, replay protection and rollback tests.
The tuned authorization and redemption paths still used 3 and 6 EF commands against later targets of 2 each.
Stage 3 must cover password rejection, concurrency and rehash in addition to the two-command success experiment.
Use `phase-1-stage-1/evidence/performance/` for raw runs and `phase-1-stage-1/PERFORMANCE.md` for implementation details.

## Stage 2 (P04) results and verification (19 December 2026)

- Solution layout (`src/Sankrav.Identity.slnx`) follows IntelliBill's Clean Architecture (`Domain ← Application ← Infrastructure ← Host / Worker / Migrations`, plus `src/backend/shared/Sankrav.Identity.Contracts` and `src/backend/tests/sankrav-identity/{unit,integration,benchmarks}`), using `WolverineFx` 6.66.1 (with build-time `codegen write` + `TypeLoadMode.Static` in containers), `ErrorOr` 2.1.1 (centralized `Common/Errors/` catalogue), and `FluentValidation` 12.2.0.
- Pinned Stage 1 stack locked in `src/backend/Directory.Packages.props` (`OpenIddict` 7.10.1, `ASP.NET Core Identity` & `EF Core` 11.0.1, `Npgsql` 11.0.0, `Microsoft.Bcl.Cryptography` 11.0.1) and `.config/dotnet-tools.json` (`dotnet-ef` 11.0.1), verified by `ArchitectureAndPinningTests`.
- Migration chain is split into Migration 1 `20261218193537_Baseline` (pure library tables: ASP.NET Core Identity, OpenIddict, Data Protection) and Migration 2 `20261218193547_PlatformTables` (feature switches, audit, key references, delivery outbox), living exclusively in `Sankrav.Identity.Migrations` with the precompiled EF Core model (`IdentityDbContextModel`) permanently enabled and guarded by `ArchitectureAndPinningTests`. Least-privilege roles (`identity_deployer`, `identity_host_runtime`, `identity_worker_runtime`, `identity_readonly_ops`) are parameterized in `scripts/db/`, disallow `UPDATE`/`DELETE` on `identity_feature_switch_audits`, and are enforced by Testcontainers integration tests.
- Measured local results (`docs/evidence/stage-2-evidence.md`):
  - **Build & quality:** `dotnet build src/Sankrav.Identity.slnx --configuration Release` (0 warnings, 0 errors), `check-agent-rules.sh` PASS, `check-limits.py` (IB1001–IB1006) PASS.
  - **Tests & coverage:** 92/92 tests passed; **94.7%** historical coverage including generated scaffolds (every assembly >= 91.0%, passing the >= 90% gate in `scripts/quality/check-coverage.py`).
  - **Container memory (Linux ARM64, untrimmed, pre-generated Wolverine handlers + compiled EF Core model, `DOTNET_GCHeapHardLimit` 64 MiB Host / 32 MiB Worker):** Pre-hardening A/B: Host **91.95 / 106.50 MiB** (budget 256 MiB), Worker **70.50 / 72.45 MiB** (budget 128 MiB), Host cold startup **690.5 ms (-27.7%)**. Post-hardening + OTel + 5-minute (300s) soak against 1,000,003-row PostgreSQL: Host **110.2 MiB at rest / 110.5–121.4 MiB bounded sawtooth** (`47.4%` of 256 MiB); Worker **95.8 MiB at rest / 95.71–104.8 MiB bounded sawtooth** (`81.9%` of 128 MiB; `109.7 MiB` after live Mailpit + SMS burst, ~18.3 MiB headroom — reported for decision alongside Azure Container Apps' `0.5Gi` platform floor in `docs/azure-proposal.md`).
  - **Volume & latency (1,000,000-user local seed + 500-req benchmark):** `seed-volume --accounts 1000000` completed in **10.74s** (`395 MB` total); `EXPLAIN ANALYZE` on 1,000,003 rows: `NormalizedUserName` **0.039 ms** `Index Scan`, `NormalizedEmail` **0.055 ms** `Index Scan`, readiness **0.027 ms** `Index Only Scan`, seeded unindexed violation **32.503 ms** `Seq Scan`. Discovery p95 **1.030 ms** (1,368 req/s, 0 DB queries); Host readiness p95 **0.717 ms** (1,648 req/s); Worker readiness p95 **0.691 ms** (1,627 req/s); `LogEventRedactor` clean path **0 B/op** (`0.96 µs/op`); `SecurityHeadersMiddleware` **0 B/op**.
  - **Security hardening & freshly recorded rehearsals (local):** Constant-time cached per-operator service auth on `/internal/*` (disabled `404` in Production/Azure; audited `set-switch`/`list-switches` CLI for deployed environments; Caddy `404` locally), real `AllowedHosts` enforcement, explicit `RestrictRecipientsToAllowList` for email + SMS, presence-based readiness for N+1 deploy & rollback, startup + runtime Data Protection key-ring decryption verification, fail-closed `SecretStore:Provider` + `VerifyFull` DB TLS + `ValidateOnStart`, fail-closed Migrations CLI allow-list, rotatable `keyId`-tagged AES-GCM envelopes, constrained 90-day local CA (`nameConstraints`), split Host/Worker `0600` secret volumes, `FOR UPDATE SKIP LOCKED` + poison-message dead-lettering Worker delivery to Mailpit + SMS simulator, PBKDF2-200k HMAC backup + independent-passphrase restore rehearsal with pre-backup/post-restore canary proof (6s), zero-residue N+1 rollback rehearsal, and guarded drop-recreate all passed.
- **Outstanding external gates after the main CI run:** operations review & sign-off on `docs/azure-proposal.md` (including flexible Azure sizing and measured Worker growth) + first `tofu plan`/`apply`, full 8-hour soak in deployed test environment (5-minute/300s local soak + 1,000,000-user local volume verified), physical Android/Apple HTTPS trust confirmation (`docs/local-https.md`), and runbook walk-through by a second operator.

## Stage 3 local handoff

- The fifth migration is `20261219110448_UseSystemRowVersions` after account core and the delivery lease index. Keep the precompiled EF user model and the migration-owned PostgreSQL account tables. Run the deployment grants script after migration. The worker needs the delivery secret and restricted SMS budget view.
- Pages at `/Account/SignIn`, `/Account/Create` and `/Account/Verify` use Application `IAccountOperations`. All six command types go through the FluentValidation boundary. Put new input rules in validators, keep state and concurrency checks in transactional writes, and never inject the store into the host UI.
- The chosen breach source is a bounded local SHA-256 list. Local limits are 100 simulated SMS per day, 60 requests per network per minute and 300 per client per minute. No live SMS or real breach dataset was provisioned.
- 183 tests passed locally, including 49 integration tests. Coverage is 94.4% after excluding generated scaffolding. See the linked evidence for query plans, allocation gates, the overload test, Chromium, Mailpit and simulated SMS. The worker reached its cgroup limit in the first 60-second run of the fifth review, with 848 new max events. Do not claim sufficient sustained headroom yet.
- Before exit, complete the open checks in the evidence document and verify the published revision in CI when authorized. Earlier owner reviews, Azure, device trust and the deployed long soak remain pending. Keep Retail and Garage untouched.
