# Runtime and adapter evidence

Measured 21 December 2026 against the local feature branch based on `5002788`. These tests used synthetic test processes and isolated PostgreSQL 17 Testcontainers databases. No user application was registered.

## Verified paths

- Release unit tests passed for Client (108), ASP.NET Core adapter (17), Host (69) and Infrastructure (93). The adapter tests use a simulated publisher to check unbound, pending and active states, matching credential versions, smoke reporting and rejection of a changed issuer, workload, callback, stale generation or wrong credential.
- `PackagedClientInteroperabilityTests` passed with a configured client and with a runtime assignment. The latter starts unbound and receives a synthetic binding through a test HTTP handler. The actual Identity Host then performs MFA sign-in, authorization, code redemption, session status and product signals. The test checks the smoke report, hold and disabled state.
- The Stage 6 integration tests passed in the combined runtime run, including the single-command status, signal and snapshot budgets. Initial OIDC failures exposed interaction with global OpenIddict cache disabling, unknown client database lookups, a missing test parameter and obsolete client seeding assumptions. The corrected OIDC groups passed targeted reruns. The explicit fixture-only client seeder runs after asserting that normal initialization left the store empty.
- `bash scripts/dev/verify-sdk.sh` packaged the three shared libraries and built the separate consumer with zero warnings or errors.

## Registry convergence

`RegistryConvergenceTests` started two in-process Identity Host instances and two Worker instances, each with a distinct replica name and its actual runtime database role. Host and Worker used separate disposable local credential files. The observer test inserted a synthetic pending binding and generation change. All four replicas acknowledged generation 1 and proved access to their assigned secrets within 26 ms after the database command returned. Generation 2 omitted the notification and all four observed it in 10,004 ms. Checks polled every 25 ms. This is a single registry reconciliation measurement at each condition. Product binding polling and a complete activation transaction were outside this timing.

## Registration scale

`RegistryScaleTests.LargestKeyRemainsAvailableAfterTheSnapshotLimit` inserted synthetic confidential clients, one per product, with an ordered client key and the cache cap at 256. Each case checked the full active list and the final client by application and client ID. The benchmark ran serially against the last key using pooled connections after one warm-up per operation. Throughput includes test-loop overhead. Durations are microseconds. A value below 0.1 is below this clock's practical resolution.

| Clients | Operation | Samples | Operations/s | p50 | p95 | p99 |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | Admission | 1,000 | 4,035 | 232.9 | 294.0 | 396.4 |
| 10 | Admission | 1,000 | 4,224 | 228.2 | 277.8 | 364.7 |
| 256 | Admission | 1,000 | 4,387 | 223.6 | 264.2 | 338.1 |
| 257 | Admission | 1,000 | 4,466 | 218.8 | 266.0 | 344.5 |
| 1 | Metadata lookup | 1,000 | 7,936,508 | <0.1 | 0.1 | 0.1 |
| 10 | Metadata lookup | 1,000 | 8,976,661 | <0.1 | 0.1 | 0.1 |
| 256 | Metadata lookup | 1,000 | 8,928,571 | <0.1 | 0.1 | 0.1 |
| 257 | Metadata lookup | 1,000 | 7,356 | 130.4 | 164.9 | 241.7 |
| 1 | Rebuild and lookup | 50 | 4,862 | 201.6 | 236.0 | 349.7 |
| 10 | Rebuild and lookup | 50 | 3,736 | 262.1 | 309.1 | 421.9 |
| 256 | Rebuild and lookup | 50 | 508 | 1,931.1 | 2,154.5 | 3,465.7 |
| 257 | Rebuild and lookup | 50 | 487 | 1,979.7 | 2,290.5 | 4,039.8 |

The 257th client's metadata lookup incurs an indexed database round trip because the client is outside the snapshot. Admission already reads the authoritative row and remains available across that boundary. Rebuild measurements include the final lookup. The 50-sample p99 is the slowest observation.

## Scope of proof

The binding transport and acknowledgement service in the interoperability test are simulated. This run does not establish production mTLS, directory ownership, hosted vault permissions, private DNS or actual multi-replica convergence. The scale test measures registration reads only. Full comparative per-flow performance, memory, allocation, queue backlog, vault traffic, a skewed distribution and sustained load remain release checks. See the [adapter integration guide](../../publishing-adapter.md).
