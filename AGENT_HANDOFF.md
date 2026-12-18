# Sankrav Identity agent handoff

**18 December 2026 · Phase 1 · Next work is Stage 2, platform and environments (P04).**

The private Identity repository and build rules are in place. Stage 1 ran as an isolated prototype.
No service solution, production endpoints, migrations, CI run or Azure deployment exists yet.
Start with the current checkout and plans. This document records the session as of the date above.

## Where to work

The active workspace is **`/Users/chanakya/projects/Sankar.identity`**. The spelling is intentional.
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
cd /Users/chanakya/projects/Sankar.identity/Sankrav.Identity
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
   then `stage-2-platform-and-environments/`. Each has `hld.md`, `sequence-diagram.md` and `implementation-plan.md`.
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
cd /Users/chanakya/projects/Sankar.identity/phase-1-stage-1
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

## Next implementation steps

1. Review the Stage 2 preconditions. Start P04 task 1 in `Sankrav.Identity/`. Create the solution,
   host, worker, migrations, domain, infrastructure, contracts reference and test projects.
   Make the build reproducible from a clean clone without absolute paths or the sibling lab.
   The SDK pin is 11.0.101. Add central package versions from the Stage 1 locks, including OpenIddict 7.10.1,
   Identity and EF Core 11.0.1 and Npgsql/provider 11.0.0. Check compatibility and package audit results again.
2. Inherit the root EditorConfig, build props and targets in every project. IntelliBill rules cap lines at 140 characters,
   files at 500 lines, members at 80 lines, parameters at six and nesting at four levels.
   Identity additionally enforces the user's 500-line class limit across handwritten partial declarations.
   Temporary fixtures verified the exact limits, one-over failures and generated-code exclusions.
3. Follow the Stage 2 plan for the isolated host and worker, deployment-only migrations, least-privilege PostgreSQL roles,
   external key custody, local HTTPS, mail sink, simulated SMS, seed, redaction, CI, backup and rollback.
   Do not modify Retail or Garage in Phase 1. Azure test provisioning requires subscription access and cost approval.
4. Implement PM1–PM13 alongside the platform. Measure host and worker against 256 MB and 128 MB respectively.
   Capture query budgets, execution plans, latency and throughput, allocations and memory, soak results,
   and failing examples for automated checks. Keep local results, CI, deployed tests and sign-offs distinct.
5. Update this handoff when the next milestone lands. Record changed paths, commits, verification commands,
   measured results and outstanding decisions. Never include credentials, private keys or real user data.
