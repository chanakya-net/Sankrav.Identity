# Sixth platform review

19 December 2026. Local verification on top of `ffdbce9`. The Release solution build completed with zero
warnings and errors. All 183 .NET tests passed, including 49 integration tests. Handwritten coverage was
4,504 of 4,772 lines (94.4%). Each assembly exceeded 90%. The 29 performance and stack tests, six saved-plan
CLI tests, 11 mocked OpenTofu runs, OpenTofu validation and formatting, and workflow lint passed.

## Disconnects and monitoring

The previous runner retried a second GET that disconnected after the first GET had succeeded. Two loopback
cases reproduced this on a new socket and a previously idle socket. Both now fail the batch immediately
without reconnecting. The positive test drops the first GET of a later batch on a socket held open across
batches. Two such drops took 302 wire requests for 300 successes. Only one recovery occurred during the four
measured batches, triggering the review warning. The other occurred during warm-up. Tests check the 19 and
20 batch failure boundary and HTTP status precedence over concurrent transport failures.

A single memory sample prompts review for a replica first seen in the last complete minute or later.
Earlier starts, unknown end times and missing required buckets retain their failure checks. These tests use
synthetic Azure Monitor data. The [previous measurements](fifth-review.md) remain the latest local resource
samples. The adjacent Host observations were 120.352 MiB at 36.446 s and 133.422 MiB at 37.745 s.
The original raw data, growth warning and warm repeat are unchanged.

## Credentials and deployment

The transport check now evaluates the same flattened exception list as the vault adapter. A transient error
alongside a nested empty aggregate stays transient. An entirely empty aggregate still propagates. Tests
cover cancellation during reads and writes. The [runbook](../../runbook.md) distinguishes the internal
access-denial classification from the public readiness responses. No additional key details are logged.

The issuer checker verifies the saved destroy-time ingress PATCH before allowing rotation or deletion.
CLI tests cover malformed plans, duplicate and deposed issuer entries, invalid ingress settings, an outdated
saved body with a corrected replacement, and the separate update step. A temporary mocked configuration
with a deliberately broken first sizing assertion produced the run name and assertion message in the CI
failure path. The original configuration passed. No Azure resources were changed.

Live certificate replacement, hostname preservation, credential recovery, the deployed eight-hour soak,
hosted CI, device trust and owner approvals remain open.
