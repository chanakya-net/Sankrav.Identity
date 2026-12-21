# Event delivery settings verification

21 December 2026 · Local automated tests on disposable PostgreSQL 17 installations.

## Operator procedure

Use **Settings → Event delivery → Idle fallback interval** with global Settings read and manage grants.
Enter a positive whole number of minutes up to 2,147,483,647 and a change reason. Review the old and new
values, then confirm with a fresh authenticator code and password. **Restore default** proposes 10 minutes
through the same confirmation. Check that every expected worker confirms the change. Missing or stale
observations keep the status at **Applying**. Reserve unique replica identities and set
`Publishing:WorkerCount` to the minimum serving count. The deployment owner must retire observations
of permanently decommissioned instances in both the registry and delivery tables.

## Evidence

- The Worker unit suite passed 5/5. Controlled elapsed time produced six idle recoveries in an hour.
  Extending at minute 8 moved the deadline to minute 15. Shortening at minute 12 made the next scan due immediately.
- The Admin web suite passed 32/32, including invalid numbers, stale writes and exact retries. Production Angular build passed.
- Real Chromium exercised the production web bundle over HTTPS on a disposable Kestrel Admin site with a
  disposable database and two running ASP.NET Core Worker hosts in the test process. Both confirmed each
  change from **10 → 15 → 22 → 10**. The browser used fresh synthetic proof for each write, checked
  invalid values, operated review by keyboard and checked horizontal overflow at 1440, 360 and 720 pixels.
  The standalone browser test passed in 6.76 seconds including infrastructure startup.
- The final filtered integration run passed 14/14 in 28.64 seconds including the explicit browser test.
  A separate empty-registry case loaded the ten-minute default with zero client registrations.
- API tests exercised global permissions, altered proofs, duplicate operations, stale edits, missing
  notification recovery within 30 seconds, and reload by a new worker. Npgsql command tracing confirmed
  that maintenance and deadline reads left a silently inserted fresh event untouched until the idle
  deadline was shortened. A running worker claimed a retry and an abandoned lease within four seconds
  with a 22-minute idle fallback.

## Reproduce

Run from the repository root with Chromium installed for Playwright, Node, Bun, .NET and Docker available.

```sh
bun run build
bun run test
dotnet test tests/backend/sankrav-identity/unit/Sankrav.Identity.Worker.Unit.Tests -c Release
dotnet test tests/backend/sankrav-identity/integration/Sankrav.Identity.Integration.Tests -c Release -- --filter-class 'Sankrav.Identity.Integration.Tests.Delivery*' --explicit on
```

## Limits

These tests use a synthetic operator and a test-only factor window. The browser run uses test fixtures.
The test hosts share a process with distinct replica identifiers. Separate hosted networks, worker
process termination during a live lease, prolonged database failure, and comparative database traffic
and latency under load still need rehearsal. The scan counter `identity.events.delivery.scans` separates
connect, notification, drain, scheduled and fallback scans. The indexed deadline watchdog and
configuration heartbeat generate their own database traffic. No aggregate database saving is claimed.
