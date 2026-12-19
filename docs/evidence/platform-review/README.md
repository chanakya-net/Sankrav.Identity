# Platform review and resource growth log

19 December 2026 · Local follow-up on the Stage 3 branch after review of Stage 2 merge `899ce40`.

See the [sixth review](sixth-review.md) for current checks and the [fifth review](fifth-review.md) for the
latest memory measurements. The [fourth review](fourth-review.md),
[third review](third-review.md)
and [second review, GC measurements and recovery checks](runtime-follow-up.md) are retained for comparison.

## Decision

**Track and explain growth across releases.** Record both passing and failing measurements. More functionality,
concurrency or cached data may warrant more CPU and memory. An increase needs a workload, a measurement and a reason.
Keep unexplained increases visible until measured again. Preserve the earlier run when tuning the code or resizing.
Local Compose currently runs Host at 256 MiB and Worker at 128 MiB. These are comparison points.
The [Azure proposal](../../azure-proposal.md) allows either service to grow to 1 vCPU with 2 GiB, 2 vCPUs with
4 GiB or another supported size. Review latency, CPU saturation, retained memory and cost together.

## Measurements

This local build includes account core and P04 fixes on top of `0cfc8c7`. It is a different workload from the
original Stage 2 empty service or the Stage 3 browser journeys. Do not subtract their memory figures to infer a leak.
The tests used ARM64 Linux containers on OrbStack, local simulated delivery and four concurrent HTTP clients.
After 50 warm-up requests per route the runner timed 500 requests per route. Each sample then ran 50 more per
route with about one second between rounds. Working set is cgroup v2 memory.current minus inactive_file.
The cgroup peak includes file cache since container startup and can predate the test. The fit is a least-squares
line over the working-set samples. Its end-to-end change differs from a simple last minus first subtraction.

| Run | Component | After warm-up MiB | Max working set MiB | Cgroup peak MiB | Fitted change MiB | Outcome |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| [First 60 s](first-60s.json) | Host | 108.715 | 129.637 | 163.715 | +14.253 | Passed original check |
| [First 60 s](first-60s.json) | Worker | 93.547 | 115.461 | 128.000 | +18.816 | **Failed original 16 MiB growth check** |
| [Warm 300 s](warm-300s.json) | Host | 128.203 | 140.363 | 256.000 | −0.759 | Passed, see interference below |
| [Warm 300 s](warm-300s.json) | Worker | 105.391 | 115.395 | 128.000 | +2.560 | Passed, pressure continued |

The first Worker run recorded 128 cgroup max events and no OOM kills or restarts. Its working set rose late in
the run from about 102 MiB at 40 seconds to 114 MiB at 60 seconds. The runtime, connection pools, telemetry,
page cache and background delivery work can all contribute. This run does not isolate their individual effects.
It gives no basis for claiming 18 MiB of spare capacity or for projecting a sustained hourly leak. Compare
a longer steady run, the same profile on a larger instance and a managed heap breakdown before attributing cause.

The five-minute follow-up used the same containers after additional local delivery tests. Worker working set
grew more slowly, with 410 additional cgroup max events. This is consistent with warming up and reclaiming
memory under pressure. A hard cap can hide additional demand. The Host reached 256 MiB only in the last two
samples, starting at 298.622 seconds. The restore rehearsal started its separate key-ring check in the Host
container at that time. Treat the peak as a mixed workload and retain it. Neither service restarted or recorded
an OOM kill. A dedicated run with higher limits is needed to estimate unconstrained demand.

| First run, 500 requests each | Median ms | p95 ms | p99 ms | Requests/s | Host allocated bytes/request |
| --- | ---: | ---: | ---: | ---: | ---: |
| Discovery | 0.271 | 0.441 | 1.380 | 12,465 | 11,967 |
| Host readiness | 0.218 | 0.379 | 0.487 | 16,119 | 6,670 |
| Worker readiness | 0.212 | 0.359 | 1.066 | 14,833 | — |

The local allocation probe measures process-wide deltas, including other concurrent work. The isolated Release
benchmark measured 624 B per structured log event and 0 B for clean text and header assignment on a reused context.

## Same build with two memory profiles

The last two runs used freshly started Host and Worker containers built with the final code changes. The
reports identify the parent revision and dirty tree because measurement preceded the local commit.
Both profiles ran the same 60-second load after the simulator checks. CPU was left at the Docker default.
The managed heap limits stayed at 64 MiB for Host and 32 MiB for Worker. Only the container memory and
swap limits changed. These measurements are local and do not predict Azure CPU performance.

| Service and profile | After warm-up MiB | Max working set MiB | Fitted change MiB | Cgroup peak MiB | New max events | Readiness p95 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Host [256 MiB](final-60s.json) | 108.668 | 122.973 | +10.346 | 155.395 | 0 | 0.449 |
| Host [512 MiB](roomier-60s.json) | 106.559 | 122.969 | +8.433 | 142.098 | 0 | 0.497 |
| Worker [128 MiB](final-60s.json) | 95.914 | 106.547 | +7.309 | 128.000 | 5 | 0.452 |
| Worker [512 MiB](roomier-60s.json) | 95.543 | 106.824 | +2.982 | 126.590 | 0 | 0.406 |

The Worker used about 107 MiB of peak working set in both runs. The 512 MiB run had no max events and
neither run had an OOM kill. This supports keeping capacity flexible while tracking demand. One run per
size cannot establish that resizing caused the smaller fitted change or that 512 MiB is required.
The newly started services and the extra background work differ from the first pair of runs above.

To repeat the second profile, add `-f docker-compose.yml -f scripts/perf/compose-roomier.yml` to Compose,
then run the same harness with `--host-limit-mib 512 --worker-limit-mib 512`. Restore the baseline with
the original Compose file. Never discard a failed result when adding a comparison.

## Repeat and compare

Run against an isolated Compose project after generating the local certificate. Keep a unique report per run.

```sh
python3 scripts/perf/load-soak.py --requests 500 --concurrency 4 --soak-seconds 300 --out artifacts/perf/soak.json
```

Retain the code revision, working tree state, architecture, image and resource settings, data volume, warm-up state,
load profile, raw samples, growth in MiB and MiB/min, peaks, latency, allocation data and outcome. Compare trends
only across the same workload and duration. Record changes to caps, caches, dataset or throughput beside the results.

The original 16 MiB threshold was introduced during this review. Following owner clarification it now triggers
a review warning. It is a prompt to explain the trend, not an acceptance target. OOM events, container replacement,
incorrect configured limits, missing measurements, HTTP errors and p95 violations still fail the run. CI retains
reports and logs on failure. A deliberately incorrect 1 MiB Worker configuration check returned exit 1.
An 8-hour deployed soak and owner review are still outstanding.

## Review findings and local checks

The review targeted the merge at `899ce40`. The changes and results here include account core from `0cfc8c7`.
No Stage 2 main build was reclassified as passing these new gates.

| Area | Evidence and limitations |
| --- | --- |
| Build and test | Release build succeeded with zero warnings and errors. All 134 tests passed, including 38 PostgreSQL integration tests. Handwritten coverage was 4,272/4,572 (93.4%). Each assembly exceeded 90%. The Docker build also succeeded but emitted CS1701 reference warnings. |
| Contracts | 36 files in both locations, 24 schema evaluations plus status, signal and size cases. Tests reject missing mandatory numeric claims and over-limit payloads. The original Stage 1 reference consumer ran in a temporary copy against the restored positional API and passed 74 decisions. Stage 2 initializer-based clients would need to rebuild using the original constructors. Confirm package versioning before publication. |
| Observability | A blocked Serilog sink and OTLP batch processor exercised the real queue implementations. Tests check bounded retention, drop behaviour, internal key masking, stripped trace fields and exclusion of exception events. External collector verification is open. |
| Readiness and credentials | 16 concurrent cold requests used one SQL command. Key-ring refresh and switch list each used one. Missing signing key returned 503 and recovered after repair with working JWKS. Secret checks use a background monitor. Vault availability during initial DB connection resolution and full cloud rotation still need testing. |
| Delivery and roles | Restored-row tests exercised Mailpit, the SMS simulator and disallowed destinations. PostgreSQL tests cover stale lease writes and role denials. External delivery remains at least once. A crash after acceptance and before acknowledgement can cause duplicates. SMS switch state is checked at claim time. |
| Local edge | Bare and mixed-case internal paths returned 404. [Caddy path matching](https://caddyserver.com/docs/caddyfile/matchers#path) is already case-insensitive. The correction adds the bare path. Re-running local CA setup in a temporary directory preserved the CA fingerprint. Separate Garage and Retail discovery stubs passed over TLS. No existing product stacks were stopped or connected. |
| Database and operations | Idempotent SQL applied twice to a fresh database. Runtime grants applied transactionally. The restore rehearsal compared public table counts and recovered the encrypted canary. The rollback rehearsal checked the failing Host revision and healthy Host and Worker after rollback. Real cross-revision browser cookie continuity remains open. |
| Plans | [Ten retained plans](plans/) cover readiness, user lookup, four seed statements, the original and updated queue claims, authorization lookup and a negative control. The PostgreSQL test used 5,000 synthetic accounts, 15,000 OpenIddict authorization rows and 50,000 deliveries. Authorization rows are only a proxy until provider sessions exist. PostgreSQL chose a sequential scan for the four-row migration history. The indexed claim and user lookup use growing tables. The negative control correctly detected a full scan. |
| CI and Azure | Actionlint and local OpenTofu formatting and validation passed. CI now archives the tested images and retains plan and measurement evidence even on failure. No hosted run, artifact download, Azure plan, deployment, teardown or Azure cost approval took place. |

### Remaining exit work

Repeat the plan run with `IDENTITY_PLAN_ACCOUNTS=1000000` in a suitably sized isolated environment, then replace
the authorization proxy with real session data when available. Review the actual deployment dataset, live key
rotation, managed identity access, provider egress boundaries and DNS/TLS. Complete device trust, independent
review, operator walkthrough and the deployed soak before stage exit. Stage 3 sign-off also remains open.
