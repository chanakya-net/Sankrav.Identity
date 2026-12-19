# Third platform review

19 December 2026. Local changes on top of `889215c`. No cloud resources were created, modified or contacted
for a deployment. Earlier measurements and the original Worker growth failure remain in the [growth log](README.md).

## What the checks prove

The Release build passed with zero warnings or errors. Of 156 passing .NET tests, 49 were integration tests.
Coverage was 4,447/4,733 lines (94.0%) with all assemblies above 90%. Six offline soak tests and five mocked
OpenTofu plans passed. Initial integration failures exposed a race between port availability and simulator readiness
and exhausted PostgreSQL connection slots across disposable databases. Simulator setup now waits for HTTP responses.
One-off fixture connections disable pooling. Host and Worker retain their own configured pool bounds.

### Delivery and concurrency

- A second dispatcher failed to claim at 119 seconds and delivered at 121 seconds. The first dispatcher's late
  failure left the row Delivered, with the second dispatcher's timestamp and two recorded attempts.
- A separate case updated the database while leaving the prior lease time intact. The final assertions checked
  status, timestamp and attempt count. They protect the row-version check independently of lease expiration.
- The encrypted queue test allowed one send to complete and blocked the other sends. With parallelism four,
  entering send five proved that the first result had been recorded. Cancellation left exactly eleven rows.
  The accepted ID was absent, all leases were clear, four attempts retained their 30-second retry time and
  seven untouched rows were due immediately with zero attempts. Plaintext queue tests cover cancellation
  before dispatch and during the first, middle and last sends.
- **Negative control**. In a disposable copy, substituting the latest xmin for the stale value made both
  stale-write tests fail with Pending instead of Delivered. Suppressing deletion left twelve rows and failed
  the settlement test. Three of eight delivery tests failed as intended. The copy was removed.
- The guarantees cover observed provider responses and successful persistence. A crash or ambiguous provider
  acceptance can still duplicate delivery. This is an at-least-once design.

### Credentials, telemetry and deployment

Only full ring verification marks Data Protection healthy. Active wrapping key changes use monitored settings.
Account proof and delivery keys share one bounded read per key on concurrent first access. Failed reads can
retry. A transient signing or encryption store failure marks readiness unhealthy and keeps the last complete
credential set during drain. Confirmed missing or invalid material withdraws the set. Readiness alone cannot
stop a client that bypasses the load balancer, so deployment must honor readiness.

An HTTP/protobuf loopback collector verified the standard trace and metric paths, signal-only settings,
signal-specific overrides and the application-configured base URI. The initial experiment showed that
`AddOtlpExporter` ignored the signal-specific environment endpoints. The code now passes those exact URLs
when supplied and lets the SDK handle the shared environment base.

[AzureRM 4.81.0](https://github.com/hashicorp/terraform-provider-azurerm/blob/v4.81.0/internal/services/containerapps/container_app_custom_domain_resource.go)
registers the hostname without an active TLS binding when no certificate is passed. The new AzAPI update
sets the dedicated Host's custom domain list with the managed certificate ID and `SniEnabled`. Its ownership
covers that entire list. Tests check the requested body, not live certificate issuance. The Worker environment
uses an internal load balancer. E4 rejects four-vCPU requests. DNS, Worker-only egress, default resource sizes
and invalid region input have plan assertions. Verify actual TLS, drift detection, reachability and teardown
in an approved subscription before accepting the deployment.

The restore rehearsal booted both services with recovered secret archives. Rollback checks passed. Chromium
accepted the login cookie in both directions with the previous Host built from `889215c`. A startup TLS
connection attempt was retried before the earlier Host was ready. The separate curl check verified the local CA.
The browser used its existing test-only certificate bypass. See the [operator procedures](../../runbook.md).

## Resource growth

The image probe without override variables reported 384 MiB of managed heap in a 512 MiB container for
each service with workstation GC. Effective processors matched the requested two for Host and one for Worker.
The local fixed heap and scaled 65% profiles matched the [previous readings](runtime-follow-up.md).
The table shows the current local Compose profile with four concurrent clients and a 60-second sampling window.
The second run used rebuilt images. Background work and prior warm-up differed between runs.

| Run | Service | Warm-up MiB | Max working set MiB | Fitted growth MiB | Cgroup peak MiB | New max events | Readiness p95 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [First](review3-load.json) | Host | 120.875 | 138.855 | +3.088 | 178.020 | 0 | 0.364 |
| First | Worker | 100.469 | 113.160 | +3.965 | 128.000 | 146 | 0.372 |
| [Second](review3-final.json) | Host | 107.469 | 126.238 | +13.026 | 168.973 | 0 | 0.348 |
| Second | Worker | 102.277 | 114.773 | +2.036 | 128.000 | 348 | 0.392 |

No OOM or restart was recorded. Both Worker runs reached the local cap while fitted growth stayed small.
Cgroup pressure and retained-memory growth measure different things. This evidence warrants tracking both.
The larger Host fitted change started from a lower baseline and finished with a lower peak working set.
These short runs cannot isolate a cause or establish sustained growth. Keep the 16 MiB review flag advisory.
Use comparable deployed traffic, the real breach dataset and longer measurements to choose Azure resources.

Remote soak checks used simulated Azure Monitor responses and connection failures. They did not run the
deployed eight-hour profile. Azure approval, actual managed TLS, device trust, hosted CI, production data and
owner sign-offs remain open.
