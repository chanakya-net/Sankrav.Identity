# Guided publishing verification

The base is `5002788aa672064192fa18c5e01d36c71be4a219` from the fetched main branch.
The source documents are in the sibling directory `04 - Guided Application Publishing`.

## Evidence by boundary

- [Wizard and review](wizard.md) includes the standalone HTTPS browser test. The [preview](wizard-preview.png)
  used the lab issuer, a disposable workload identity and fictional data.
- [Runtime and SDK](runtime.md) covers unbound startup, sign-in, 257-client lookup and four-instance reconciliation.
- [Delivery](delivery.md) covers live rescheduling, retry, lease, missed notifications and the Settings browser test.
- `PublisherTests` exercises the Admin API, two authenticated operators, action-bound MFA, replay,
  the restricted PostgreSQL publisher role, real staging and activation transactions, quorum, two clients on
  one product and rejection on loss of authority. Network probes, reader stamps, rehearsal results and smoke
  acknowledgements use synthetic test doubles in this suite. It checks that a credential read from the wrong
  workload is denied, an early acknowledgement is rejected, and an identical binding read can return 304.
- The private API test starts the publisher against transient PostgreSQL, checks its authority pins and directory
  constraints and verifies that abandoned credentials are reconciled. Broker tests use substitute Key Vault clients.
  The isolated Docker trial used real TLS on the binding port and a different self-signed directory principal.
  A certificate without assignment received 204. A directory attestation authorized the synthetic preview server.
- A separate deployment script check applied the generated idempotent EF migration script twice to a new database
  and verified the Worker role's restricted read. The compiled EF model was regenerated. Static Wolverine
  generation remains enabled in Host and Worker image builds.

## Comparative local measurements

Both Release microbenchmark runs passed all 13 allocation checks. The baseline used a temporary archive of
the base commit. The implementation run included concurrent development and testing. Numbers below are
means in microseconds from the repository benchmark. They do not measure end-to-end p95.

| Operation | Base | Implementation | Allocations in implementation |
| --- | ---: | ---: | ---: |
| Build claims | 0.52 | 0.80 | 664 B |
| Sign ID token | 737.98 | 742.18 | 9,705 B |
| Serialize status batch of 10 | 7.47 | 7.84 | 5,472 B |
| Sign event batch of 100 | 768.22 | 777.94 | 89,308 B |
| Sign logout token | 736.57 | 747.47 | 2,928 B |

## Remaining release gates

A single continuous no-redeployment trial across two distinct product servers and a sibling, with a working
independent rehearsal runner, synthetic traffic canary and deployment fingerprints, has not been demonstrated.
The component and browser tests cover complementary portions of that journey. Hosted infrastructure apply,
real vault permissions, deployment routing, a complete comparative load and fault rehearsal and the user's
first local application remain separate checks. The private directory and independent test runner are external
trust authorities. Missing attestations prevent activation. See the [operator runbook](../../publishing.md).

## Local verification summary

The full publishing run had 696 standard passes and two explicit browser journeys, both separately passed.
Coverage was 92.8% overall and at least 90% for every production assembly. An earlier full run stalled
on double disposal of a pooled database reader during client disable. After a single-lifetime fix, two complete
runs passed the affected operation. The Release build finished with zero warnings and errors.
OpenTofu validation and 12 mocked tests passed.

Following the requested Operators and sign-in UI changes, all 42 selected account, OIDC and operator integration
tests passed. All 39 Angular tests, lint, production build, the isolated UI browser check and the Release solution
build passed. The [local report](local.md) distinguishes the original clean handoff and subsequent UI update.
