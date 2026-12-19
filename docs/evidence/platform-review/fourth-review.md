# Fourth platform review

19 December 2026. Local work on top of `8dbb005`. The [growth log](README.md) retains earlier measurements,
including the failed 18.816 MiB Worker growth check. Stage exit and cloud approval remain open.

## Local verification

- The Release solution build passed with zero warnings and zero errors. All 172 .NET tests passed, including
  49 integration tests. Coverage was 4,477 of 4,752 handwritten lines (94.2%). Every assembly exceeded 90%.
- The Release allocation gate measured clean structured events at 624 B/op and sensitive structured events
  at 1,488 B/op over 10,000 iterations. The new sensitive-event limit is 2,048 B/op to allow variance above
  the measured baseline while flagging substantial increases. Clean text and security headers measured 0 B/op.
- The Compose checks verified the TLS edge, internal-route blocking, simulated email and SMS, and failed
  delivery of blocked and malformed recipients. The test project and volumes were removed afterward.
- All 15 Python tests passed with resource warnings enabled. OpenTofu validation, six mocked plans and three
  stateful mocked applies passed. CI now runs the Python suite through unittest discovery.

## What changed

The Key Vault adapter treats HTTP 401 and 403 as definitive access loss. Tests changed a previously healthy
signing or encryption secret to a 403 and verified both credential withdrawal and eviction of cached OpenIddict
options. The same checks cover invalid configuration. Status 0, 408, 429 and server errors remain transient.
A transport exception from a healthy state left the keys available for drain and readiness unhealthy. Other tests
cover concurrent account proof reads, ring health invalidation, aborted responses and exception logging.

The Host owns the entire custom domain list and has no inline secrets. The [operator procedure](../../runbook.md#custom-issuer-and-remote-soak-verification)
covers existing state and cutover. The mocked OpenTofu execution trace showed the same order on forced
hostname and certificate replacement and on issuer removal. OpenTofu removed the binding resource from
state, ran the destroy action, then deleted the managed certificate and hostname registration. The replacement
registered a new cleanup action before binding. This checks dependency order only. Check Azure PATCH acceptance,
certificate issuance, actual TLS, drift, removal and full teardown in the approved test subscription.

A local HTTP/1.1 server dropped a reused TCP connection during warm-up and again during steady sampling.
Both recovered on fresh sockets. The first test draft placed the second close at the end of the initial burst
because the retry replays a whole batch. The corrected fixture verifies the phase and socket change. A separate
test verifies a failed retry counts once. A concurrent HTTP 503 still fails the batch. The runner explicitly closes
remaining sockets at shutdown after a test exposed an unclosed socket.

Synthetic Azure Monitor tests cover first-minute counter resets, subsequent restarts, per-replica gaps and late
metrics for all three signals. An eight-hour fixture detected one missing CPU minute. The memory calculation
excludes the burst and partial minutes. No remote workload was run.

## Resource growth

The [raw 60-second sample](review4.json) used local ARM64 Compose, four concurrent clients, 500 requests per
endpoint after warm-up and rounds of 50 per endpoint. It records the parent revision and the dirty working tree.
The local profiles were 256 MiB for Host and 128 MiB for Worker, with fixed managed heaps of 64 and 32 MiB.

| Service | After warm-up MiB | Max working set MiB | Fitted growth MiB | Cgroup peak MiB | New max events | Initial readiness p95 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Host | 108.688 | 124.371 | +8.238 | 160.227 | 0 | 0.429 |
| Worker | 98.777 | 107.609 | +4.457 | 128.000 | 12 | 0.405 |

Discovery p95 was 0.409 ms. The process allocation probe reported 11,995 bytes per discovery request and
6,110 bytes per Host readiness request. No restart or OOM was observed. Compared with the
[previous rebuilt run](third-review.md#resource-growth), Worker fitted growth increased from 2.036 to 4.457 MiB
while its maximum working set fell from 114.773 to 107.609 MiB and new max events fell from 348 to 12.
Different starting memory, cache and background work limit attribution from short runs. The Worker still reached
its cgroup limit. Continue tracking pressure and retained growth independently. The 16 MiB growth flag is
advisory. Keep failed measurements and compare longer runs with real breach data before sizing Azure.
The [sizing proposal](../../azure-proposal.md) permits larger CPU and memory configurations as demand grows.

Hosted branch CI, live Azure and Key Vault checks, the deployed eight-hour soak, physical device trust,
operator walkthrough, production breach data and owner reviews remain open.
