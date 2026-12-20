# Identity platform completion verification

20 December 2026 · local candidate based on main `4d589802733927b5f8cc93b575939967c599e399`.
The repository was clean before implementation. This record covers Identity only. See the
[deployment runbook](../../platform-completion-runbook.md) and
[78 acceptance cases](../../Identity%20Platform%20Completion/07-acceptance-criteria.md).
Local checks do not authorize a release.

## Scope and release gates

| Packages | Implemented and checked locally | Outstanding evidence or capability |
| --- | --- | --- |
| W01–W02 | Clean worktree baseline, scoped commands, one-use proof, replay, audit rollback, query limits | Independent operational acceptance |
| W03–W06 | Durable operators, separate authentication role, grants, dual approval, invitations, recovery cancellation and reissue, protected initial pair | Real named-operator migration and independent enrollment provider |
| W07–W10 | Managed web drafts, exact allowlists, independent verification and publication, hold, activation and revision history | Owner attestation, real callback and signed receiver tests, replica rotation and retirement rehearsal |
| W11–W12 | Session age generations, authoritative admission, enrollment dependency and mandatory MFA checks, emergency holds | Remaining password, proof, lockout, rate and delivery settings are deployment-controlled. Scheduled cohort rollouts and replica reporting remain open |
| W13–W15 | Scoped masked session pages, reviewed single-session action, all binding revocation, operation receipts and product status | Consumer-side application and offline testing, including 1,000 measured revocations |
| W16–W20 | Razor case journeys, versioned product decisions, assignments, evidence access, delay, activation and re-enrollment | External evidence vault and verified delivery custody. Notices require manual provider confirmation. Field-level disposal and automatic relinking suppression after disposal remain disabled and require retention policy |
| W21–W24 | Checkpoint verification, masked audit search and streaming CSV, delivery receipts, bounded replay, counters and optional collector alerts | Independent immutable store, collector deployment, incident paging drills and actual product receipts |
| W25–W27 | Opt-in WebAuthn, expiry and removal, Docker images, synthetic load, backup and isolated restore | Device matrix, independent hosted origins and key rotation, production-sized samples, deployed eight-hour soak, RTO and RPO sign-off |
| W28–W30 | Versioned contracts and deployment controls, five Claude review rounds | Real Retail, Garage and Messaging pilots, hosted CI and security, privacy, operations, accessibility and product approval. No live cohort promoted |

## Final local gates

Release build passed with zero warnings and errors. All 442 .NET tests passed. Handwritten coverage
was 92.4% overall, with the lowest production assembly at 90.5%. The 26 frontend tests, lint,
Angular production build, 13 allocation limits, 29 performance script tests, two operator tooling tests,
six infrastructure Python tests and 11 OpenTofu mock tests passed. Both v2 schemas are in the local
Contracts 1.1.0 package. The tests do not constitute a formal security or production release approval.

## Security verification

- The clean baseline passed 388 .NET tests with 92.2% coverage. Use .NET 11.0.101, Bun 1.4.5,
  the frozen lockfile and Chromium with a virtual WebAuthn authenticator. Follow the commands in
  [the implementation plan](../../Identity%20Platform%20Completion/06-implementation-plan.md).
- The deployment SQL was generated and applied twice to a clean scratch database. Admin v3 was
  reapplied in a disposable deployment. A second backup and recovery drill took 12 seconds on the local
  sample, including independent Host and Worker key restoration, canary decryption, case and operator
  evidence comparison, and readiness on an isolated network. The final schema was
  `20261220160000_MfaEnrollmentInvariant`. This is a small, quiescent fixture.
- The restricted case command accepted synthetic evidence, authorization, failed and delivered attempts.
  A repeated success failed. Verified a 24-hour interval in the database. The checkpoint tool verified
  29 synthetic audit rows with a separate temporary key. No actual customer or product messages were sent.
- The Admin image built from the frozen Angular sources with separate build stages. Chromium exercised login,
  operator workspaces, review cancellation, six viewport widths and logout. The separate disposable
  `session-revocation.mjs` journey used two Retail clients, Garage and a separate phone. Exactly three
  bindings ended and two product events were committed. The phone and account revision survived.
- Early runs exposed a transaction terminator error, a session projection alias mismatch, stale
  fixture counts, an architecture check on credential writes, and an enrollment cooldown in the
  password-reset test. Corrected these and reran the gates. The first browser smoke used an absent demo
  name. It now targets the seeded Alice fixture and waits for the conditional confirmation controls.

## Performance

Alternating local .NET Release runs on macOS ARM64 used an in-process ASP.NET test server, PostgreSQL 17
in Docker and six concurrent workers. Each run used 1,200 measured ten-binding requests after 60 warmups
and 120 OIDC flows. The same StatusVolumeTests source was copied to a detached main worktree for comparison.
Concurrent build activity affected the third candidate run. All samples are retained below. Times are in ms.

| Run | Status p50 / p95 / p99 | Status requests/s | Authorization p95 | Redemption p50 / p95 / p99 | Flows/s |
| --- | --- | ---: | ---: | --- | ---: |
| Main 1 | 0.79 / 1.36 / 4.86 | 6122 | 7.92 | 5.08 / 8.25 / 9.86 | 528 |
| Candidate 1 | 0.79 / 1.25 / 2.79 | 6438 | 8.59 | 4.85 / 8.71 / 10.05 | 554 |
| Main 2 | 0.71 / 1.11 / 3.76 | 7040 | 18.18 | 4.58 / 8.82 / 19.10 | 557 |
| Candidate 2 | 0.82 / 1.37 / 4.08 | 6150 | 7.87 | 5.62 / 8.76 / 9.70 | 486 |
| Main 3 | 0.84 / 1.63 / 3.14 | 5975 | 10.04 | 5.35 / 10.12 / 19.08 | 511 |
| Candidate 3 | 1.09 / 2.07 / 3.84 | 4650 | 34.12 | 6.20 / 13.34 / 15.74 | 361 |

Median Status p95 moved from 1.36 to 1.37 ms and median redemption p95 from 8.82 to 8.76 ms.
Median throughput moved from 528 to 486 flows/s. Treat the drop and variability as a capacity risk.
The candidate deliberately spends more database commands to check authority at admission and redemption.
See the [query budgets](../../query-budgets.md). The plan tests verify indexed session expiry after a
strict policy has been superseded, with 2,000 live sessions. The small policy table can still use a scan.

A separate local HTTPS Docker sample of 400 ten-binding requests at concurrency 16 measured
3,792 requests/s, 37,917 bindings/s, p50 3.58 ms, p95 5.68 ms and p99 12.18 ms.
Batch sizes 1 and 50 also passed. Host memory went from 103.9 to 132.5 MiB of 256 MiB.
Worker memory went from 98.93 to 99.59 MiB of 128 MiB. These short runs preceded the final MFA
constraint. Neither the fixture nor the in-process tests measure real consumer enforcement time.

## Independent review log

Claude in the adjacent Rex pane performed read-only code review. Codex ran verification.

1. Four high, five medium and two low findings. Fixed late product holds, stale recovery markers, stuck
   approvals, deployment evidence intake, frozen operator recovery, stale registration and policy authority,
   reassignment after suspension, stale role decisions, expiry delivery, passkey notices and audit disclosure.
2. Fixed the policy sweep after relaxation, duplicate concurrent product responses and authorization timing
   guidance. The race test sends ten identical review decisions and checks a single committed receipt.
3. No significant findings remained in the rechecked paths.
4. Reviewed additional MFA concurrency, alerting and Docker changes. Fixed ingestion delay tolerance, quiet
   redemption windows and stale frontend packaging.
5. Claude reported no significant findings remaining and confirmed all three follow-ups.
