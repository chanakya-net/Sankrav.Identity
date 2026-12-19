# Runtime & Memory Settings (Stage 2 PM8 / PM9)

Recorded settings derived from Stage 1 measurements (`phase-1-stage-1/PERFORMANCE.md`) and used in the local Compose regression profile.

## Process & GC Configuration

The published runtime configuration omits `System.GC.Server`. Neither image bakes in a heap or mode override.
The [third review](evidence/platform-review/third-review.md) includes unmodified image checks and effective CPU counts.

| Setting | Host (`256 MiB` container) | Worker (`128 MiB` container) | Rationale |
|---|---|---|---|
| Publishing mode | Untrimmed, non-R2R | Untrimmed, non-R2R | Stage 1 proved full/partial trimming raises IL2026/IL2104 warnings and fails DI startup without fragile preservation lists. Start untrimmed and verify under real container limits. |
| `ServerGarbageCollection` / `DOTNET_gcServer` | unset / `0` | unset / `0` | The project clears the Web SDK default. Compose selects workstation GC. Azure selects the mode per service. |
| `DOTNET_GCConserveMemory` | `5` | `5` | Balanced memory conservation without excessive pause regression. |
| `DOTNET_GCRetainVM` | `0` | `0` | Releases unused managed segments back to the OS. |
| `DOTNET_TieredPGO` | `0` | `0` | Avoids PGO metadata overhead for low-memory footprint. |
| `DOTNET_GCHeapHardLimit` | `0x4000000` (64 MiB) | `0x2000000` (32 MiB) | Only the local regression profile sets fixed per-service heap limits. |

> **Azure Container Apps sizing note:** The `256 MiB` Host and `128 MiB` Worker limits are local Compose and CI regression baselines. Track growth and explain increases even when a run fails. [Latest local measurements](evidence/platform-review/fourth-review.md) include both working set and cgroup pressure. Azure CPU and RAM are flexible starting estimates and can be increased independently per service (for example `1 vCPU / 2 GiB` or `2 vCPU / 4 GiB` on Container Apps Consumption via `var.runtime_cpu`, or a Dedicated workload profile if `1 vCPU` with higher RAM beyond Consumption's 2:1 ratio is needed). Azure uses `DOTNET_GCHeapHardLimitPercent=0x41` (65% decimal) by default. `DOTNET_gcServer` defaults on for 2 or more vCPUs. Tune managed heap, GC mode, connection pools and replicas per service in `runtime_limits`. [Container measurements](evidence/platform-review/runtime-follow-up.md) verify both profiles. See [docs/azure-proposal.md](azure-proposal.md) for the sizing policy and growth log.

> **Stage 2 local SMTP note:** Stage 2 uses BCL `System.Net.Mail.SmtpClient` for the local Mailpit test sink to avoid MailKit/BouncyCastle's ~35 MiB memory overhead in the 128 MiB Worker (`SmtpEnableSsl` defaults to `false` for local Mailpit). Before sending real production email in Stage 3+, replace SMTP with an HTTPS email provider API over `HttpClient` (or re-evaluate TLS SMTP).

## Data Access Defaults (PM2 / PM9)

- `QueryTrackingBehavior.NoTracking` set globally on `IdentityDbContext`.
- Lazy loading packages (`Microsoft.EntityFrameworkCore.Proxies`) forbidden by architecture tests.
- Pooled `DbContext` (`AddDbContextPool`, pool size 8 host / 4 worker) with pre-compiled EF Core runtime model (`UseModel(IdentityDbContextModel.Instance)`, regenerated via `scripts/db/regenerate-compiled-model.sh`).
- Bounded Npgsql connection pool (`MaxPoolSize=20` host, `4` worker) with `MaxAutoPrepare=32;AutoPrepareMinUsages=2;IncludeErrorDetail=false`.
- Source-generated JSON (`ContractJson` and `IdentityJsonContext`) on hot paths.
- Bounded async log buffers (`Serilog.Sinks.Async`, `blockWhenFull: false`) that drop on overflow rather than growing heap.
