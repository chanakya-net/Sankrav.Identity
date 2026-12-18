# Runtime & Memory Settings (Stage 2 PM8 / PM9)

Recorded settings derived from Stage 1 measurements (`phase-1-stage-1/PERFORMANCE.md`) and enforced in Dockerfiles and project files.

## Process & GC Configuration

| Setting | Host (`256 MiB` container) | Worker (`128 MiB` container) | Rationale |
|---|---|---|---|
| Publishing mode | Untrimmed, non-R2R | Untrimmed, non-R2R | Stage 1 proved full/partial trimming raises IL2026/IL2104 warnings and fails DI startup without fragile preservation lists. Start untrimmed and verify under real container limits. |
| `ServerGarbageCollection` / `DOTNET_gcServer` | `false` / `0` | `false` / `0` | Workstation GC keeps steady-state working set compact on small containers. |
| `DOTNET_GCConserveMemory` | `5` | `5` | Balanced memory conservation without excessive pause regression. |
| `DOTNET_GCRetainVM` | `0` | `0` | Releases unused managed segments back to the OS. |
| `DOTNET_TieredPGO` | `0` | `0` | Avoids PGO metadata overhead for low-memory footprint. |
| `DOTNET_GCHeapHardLimit` | `0x4000000` (64 MiB) | `0x2000000` (32 MiB) | Keeps managed heap safely below container RSS cap (consistent across Dockerfiles, Compose, and OpenTofu). |

> **Azure Container Apps sizing note:** Azure Container Apps requires a minimum `0.5Gi` (`512 MiB`) allocation for `0.25` vCPU. Hard 256/128 MiB container caps apply in Compose; in Azure only the 64/32 MiB GC heap cap is enforced inside the 0.5Gi container (reported in `docs/azure-proposal.md` for explicit decision).

> **Stage 2 local SMTP note:** Stage 2 uses BCL `System.Net.Mail.SmtpClient` for the local Mailpit test sink to avoid MailKit/BouncyCastle's ~35 MiB memory overhead in the 128 MiB Worker (`SmtpEnableSsl` defaults to `false` for local Mailpit). Before sending real production email in Stage 3+, replace SMTP with an HTTPS email provider API over `HttpClient` (or re-evaluate TLS SMTP).

## Data Access Defaults (PM2 / PM9)

- `QueryTrackingBehavior.NoTracking` set globally on `IdentityDbContext`.
- Lazy loading packages (`Microsoft.EntityFrameworkCore.Proxies`) forbidden by architecture tests.
- Pooled `DbContext` (`AddDbContextPool`, pool size 8 host / 4 worker) with pre-compiled EF Core runtime model (`UseModel(IdentityDbContextModel.Instance)`, regenerated via `scripts/db/regenerate-compiled-model.sh`).
- Bounded Npgsql connection pool (`MaxPoolSize=20` host, `4` worker) with `MaxAutoPrepare=32;AutoPrepareMinUsages=2;IncludeErrorDetail=false`.
- Source-generated JSON (`ContractJson` and `IdentityJsonContext`) on hot paths.
- Bounded async log buffers (`Serilog.Sinks.Async`, `blockWhenFull: false`) that drop on overflow rather than growing heap.
