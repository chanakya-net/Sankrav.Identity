# Second platform review and resource measurements

19 December 2026. Changes measured locally on top of `a4a508e` before commit. The goal is to explain resource
growth as the workload changes. Keep failed results in the [original log](README.md), including the first
18.816 MiB Worker increase. The 16 MiB fitted-growth threshold prompts review. It does not limit Azure sizing.

## Measured managed heap limits

`python3 scripts/perf/verify-runtime.py` ran a small .NET probe in the built images with each service's published
runtime configuration and an isolated network. The readings below are `GC.GetGCMemoryInfo().TotalAvailableMemoryBytes`.
They describe the managed heap ceiling. Process RSS, cache and container memory can differ significantly.

| Profile | Container | CPUs | .NET heap bytes | GC |
| --- | ---: | ---: | ---: | --- |
| Host local | 256 MiB | 2 | 67,108,864 | Workstation |
| Host scaled | 4 GiB | 2 | 2,791,728,742 | Server |
| Worker local | 128 MiB | 1 | 33,554,432 | Workstation |
| Worker scaled | 2 GiB | 1 | 1,395,864,371 | Workstation |

Compose sets the local fixed limits. The runtime images allow the environment to select GC mode and heap size.
OpenTofu defaults to 65% of RAM, leaving 35% for other memory use. The percentage is a starting assumption.
The [.NET GC settings reference](https://learn.microsoft.com/en-us/dotnet/core/runtime-config/garbage-collector)
explains hexadecimal environment values. The default is `0x41` for 65 decimal. Server GC defaults on from 2 vCPUs.
Use `runtime_cpu = { host = 2, worker = 1 }` for the scaled example. For 1 vCPU with 4 GiB RAM, use
`runtime_cpu = { host = 1, worker = 0.25 }` and `dedicated_memory_gib = { host = 4 }` to opt the Host into E4.
Check [workload profile capacity](https://learn.microsoft.com/en-us/azure/container-apps/workload-profiles-overview)
and cost before provisioning. The CPU and RAM examples authorize no deployment.

Set `runtime_limits` separately per service for heap_percent, server_gc, db_pool, context_pool, min_replicas
and max_replicas. Keep combined connection demand across replicas and rolling revisions within the selected
`postgres_sku` capacity. Test with the production breach list before choosing a size. Its memory use has not
been measured with the approved production dataset.

## Local 60-second runs

Four clients, 500 timed requests per endpoint followed by 50 per sampling round. Both runs used the original
local caps and removed the delivery check's synthetic rows before measurement. The second followed the stub
checks and additional recovery work. The runtime probe and test suite also used this machine during the second
run. These are observations under development load, not a controlled performance comparison.

| Run | Service | Warm-up MiB | Max working set MiB | Fitted change MiB | Cgroup peak MiB | New max events | Readiness p95 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [First](runtime-load.json) | Host | 110.152 | 130.379 | +14.562 | 186.949 | 0 | 0.389 |
| First | Worker | 99.191 | 114.242 | −1.073 | 128.000 | 81 | 0.391 |
| [Second](runtime-final.json) | Host | 107.230 | 127.387 | +13.628 | 170.164 | 0 | 0.729 |
| Second | Worker | 110.781 | 115.867 | +2.106 | 128.000 | 466 | 0.872 |

Both runs passed without OOM events or restarts. The Worker hit its memory limit repeatedly even though fitted
growth remained small. The working set excludes inactive file pages. Cgroup peaks include them. The results
justify a higher-limit comparison and longer representative load, especially with sustained deliveries.
They do not establish a leak or prove spare capacity.

## Local results and residual risks

- Release build passed with zero warnings or errors. Docker SDK builds emitted reference warnings (CS1701).
  All 145 tests passed, including 45 integration tests. Handwritten coverage was 4,402/4,678 (94.1%).
- Rotation tests cover complete key refresh, missing overlap keys, repair and duplicate identifiers.
  Startup tests covered a missing database connection secret and recovery on both processes. Controller
  and page input validation remains at the existing FluentValidation boundaries.
- PostgreSQL `xmin` tracks switch and sink updates. An ABA change rejected a stale same-value update and
  preserved the two committed audits. The generated idempotent script does not create physical xmin columns.
  It ran twice on an empty database. The [authorization lookup](plans/runtime-authorization.json) and
  [claim plan](plans/runtime-claim.json) include an indexed lookup and an executed SMS switch check.
- The original cancellation test counted eleven unleased rows. It did not prove deletion of the accepted
  row or check every retry value. The [third review](third-review.md) adds those assertions and negative controls. Crash or provider ambiguity can still duplicate a send. The separate SMS spend
  counter remains conservative after cancellation. SMTP and HTTP simulator tests ran inside the .NET suite.
- Rollback checked Host and Worker readiness before and after the additive migration and 503 with healthy
  liveness for both negative revisions. The restore exercise used independent authenticated secret archives
  and a restored Worker with external delivery disabled. Chromium verified password sign-in and reused the
  cookie in both directions with the previous Host image built from `a4a508e`. Reproduce on a Local stack
  using `bash scripts/ops/verify-rollback-cookie.sh <previous-local-host-image>`. Chromium bypassed certificate
  errors for this test. Separate curl checks verified the local CA. Both client stubs reached discovery and JWKS.
- OpenTofu formatting, validation and two mocked plans passed. Worker provider egress uses a separate
  subnet and Container Apps environment. The custom issuer requires an Azure DNS zone and uses
  [managed certificate validation](https://learn.microsoft.com/en-us/azure/container-apps/custom-domains-managed-certificates).
  AzurePlatformDNS is explicitly allowed. The [platform guidance](https://learn.microsoft.com/en-us/azure/container-apps/firewall-integration)
  notes the special treatment of Azure DNS by NSGs. Shared Azure service tags still need live egress review.
  Reprice the additional environment, optional Dedicated nodes, diagnostics and alerts before approval.
- The deployed load mode takes `--azure-host-id`, `--azure-worker-id`, `--host-url`, `--soak-seconds 28800`
  and `--out`. It requires an authorized Azure CLI session. It queries per-replica memory, CPU and restarts
  from Azure Monitor and sends requests only to the public Host. Only simulated metric input was tested.
  Check ingestion lag, replica churn and actual alert delivery in the approved environment.
- Secret API timeouts, key loss and retries have local coverage. Actual Key Vault outages and rotation,
  custom DNS and TLS issuance, cloud provisioning and teardown, hosted CI, device trust and owner approvals
  remain open. No external provider send or Azure deployment was performed.
