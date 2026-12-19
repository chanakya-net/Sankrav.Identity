# Fifth platform review

19 December 2026. Local changes on top of `a8dd27e`. The [growth log](README.md) retains earlier measurements
and failures. Cloud deployment and the deployed eight-hour soak still require approval.

## Local results

The Release build had zero warnings and errors. All 181 .NET tests passed, including 49 integration tests.
Handwritten coverage was 4,502 of 4,772 lines (94.3%). Every assembly exceeded 90%. The Release allocation
gate measured 624 B/op for structured logs and 1,488 B/op for sensitive structured logs. Clean text and
security headers both measured 0 B/op. The Compose test verified TLS, internal-route blocking, simulated
SMTP and SMS, allowlists and malformed recipients. Test containers, volumes and networks were removed.

All 25 Python tests passed with resource warnings promoted to errors. The workflow also checks stderr for
warnings raised during object finalization. The tests use loopback HTTP/1.1 and injected faults. They verify
socket eviction on 503, fresh and reused sockets, failure during the response body, interrupted requests,
sibling failures, threshold boundaries, late scale-out and cleanup timeouts. In the two-disconnect test the
original 303-request expectation failed. The runner now makes 302 attempts for 300 successful requests
because it no longer replays a successful GET. An injected five-second delay before an eligible disconnect
failed the p95 gate after recovery. Continuous reconnects across 20 measured batches failed the run.
The initial thresholds are advisory above 1% and fatal above 10% after 20 measured batches. This permits
a warning on short samples where one stale socket would dominate the rate. Revisit these thresholds against
deployed traffic. A timeout, refused connection, TLS error or truncated body always fails its batch.

Key Vault failures now distinguish denied access from a revoked-key state transition. Direct and nested
401/403 results take precedence over 404, followed by other permanent request failures. Unrelated aggregates
propagate. A wrapped missing secret retained the five-second negative cache. Denied access withdraws loaded
credentials even if a temporary policy mistake caused the denial. A concurrency test observed all four digest
callers waiting while only one secret read was outstanding.

OpenTofu validation and all 11 mocked tests passed. The issuer cleanup and Host share ingress settings.
The plan checker accepted paired rotation and rejected a certificate-only replacement. In two temporary
copies, removing either replacement trigger independently made the checker fail even though the end-state
assertions passed. The copies were removed. The [runbook](../../runbook.md#custom-issuer-and-remote-soak-verification)
explains how to check the actual saved plan. Direct OpenTofu invocation can bypass this check. The cleanup
action still clears all custom domains. Keep the paired replacement rule until Azure tests confirm that
a Disabled binding preserves the hostname and allows certificate deletion and reissuance.

## Resource growth

Each run used the same ARM64 Compose containers with limits of 256 MiB for Host and 128 MiB for Worker,
four clients, 500 initial requests per endpoint and 50 per endpoint per round for 60 seconds. Samples record
the parent revision and a dirty tree. Cgroup peaks include cache and persist across both runs. Event counts
are changes within each run. The comparison baseline is the [previous review](fourth-review.md).

| Sample | Service | First / last working MiB | Max working MiB | Fitted growth MiB | Cgroup peak MiB | New max events | Initial readiness p95 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [First](review5.json) | Host | 114.375 / 133.609 | 135.426 | **+20.911** | 196.480 | 0 | 0.342 |
| First | Worker | 103.629 / 110.246 | 116.617 | +4.759 | 128.000 | 848 | 0.387 |
| [Warm repeat](review5-warm.json) | Host | 134.359 / 129.426 | 134.359 | −3.037 | 199.727 | 0 | 0.344 |
| Warm repeat | Worker | 111.152 / 108.312 | 114.754 | +7.352 | 128.000 | 167 | 0.378 |

**Host growth exceeded the 16 MiB advisory threshold on the first run.** Working memory rose from
120.352 MiB at 36.4 seconds to 133.422 MiB at 37.7 seconds and finished near that level. The repeat
started there and declined. This pattern is consistent with a one-time increase during warm-up. The cause
remains unconfirmed. Discovery p95 was 0.393 and 0.495 ms. Process allocation per discovery request was
11,962 and 12,023 bytes, and per Host readiness request was 6,045 and 6,032 bytes.

Neither run recorded an OOM or restart. Worker pressure persisted in both runs and exceeded the previous
12 events. Its warm fitted trend rose despite a lower last sample. The fit uses the entire series. Keep
tracking both working memory and cgroup pressure. Compare longer runs with the production breach dataset,
GC measurements and more Worker RAM before selecting [Azure capacity](../../azure-proposal.md).
Live Azure ingress, credential recovery, hosted CI, production data, device trust and owner reviews are open.
