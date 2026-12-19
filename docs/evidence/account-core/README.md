# Account core local evidence

19 December 2026 · Phase 1 Stage 3 · Local implementation on top of merge `899ce40`. Stage exit remains open.

## How requests reach persistence

Razor Pages depend on `IAccountOperations`. The Application implementation reads the clock once and validates each typed request with FluentValidation before calling `IAccountStore`. The six validators cover sign-in, issuing and verifying a proof, password reset, password establishment and the protected history marker. They use the same assembly scanning convention as the other Application validators. This boundary also protects in-process callers that do not dispatch through Wolverine. Account input errors return safe catalogue errors. Attempted values and validation messages never enter the response.

Contact validation covers raw syntax and permitted delivery destinations. Parsing uses MailAddress and libphonenumber, with IN as the default region and E.164 for stored phone keys. The email default uses invariant uppercase while retaining dots and plus tags. The service can quarantine two previously verified contacts after a normalization policy change. Only trusted reconciliation can initiate that comparison. Untrusted requests cannot quarantine an existing owner by submitting a duplicate.

Account state, current revision, verified ownership, rate limits and proof use are database decisions. The account store uses parameterized Npgsql statements on the existing bounded pool with auto-prepare. The Identity user retains the ASP.NET password, lockout and stamp columns. CredentialWriter couples stamp and revision rotation. Account history cannot go backwards, the protected marker cannot be cleared and the host cannot delete subjects or change audit history. Cookies check account status and revision. The durable account event records remain internal until Stage 6.

## Configuration

The host binds `Accounts` in appsettings.json. The checked-in defaults follow section 14, with six digits from the Identity phone provider or the email code generator. Lockout begins at five failures for five minutes and doubles up to 64 times the initial duration. The local defaults use two hashing permits, eight waiters, 20 attempts per account or destination per minute, 60 per network and 300 per client per minute. A network is an IPv4 /24 or IPv6 /64. The portal supplies a fixed client key until the Stage 4 registry exists.

Local SMS requires the deployment setting, database switch and simulator allowlist. The local daily cap is 100. The host counts issue attempts conservatively, including denied requests. The worker reserves actual attempts separately, including notifications and retries, through a restricted single-row view. SMS is disabled by default. The local SMTP and webhook outputs are Mailpit and the SMS simulator. The platform test sink remains separate from the encrypted account queue.

The development, Local and Testing environments use four illustrative hashes when no file is configured. Other environments require `Accounts__BreachFile` containing one 64-character SHA-256 digest per line, maximum 6,500,000 bytes. Missing, empty and malformed files fail startup. Protect and provision the real dataset separately. The proof HMAC key `account-proof-v1` belongs to the host. Only the separate AES-GCM delivery key `account-delivery-v1` is shared with the worker. The local seeder provisions both.

## P04 review follow-up

The original coverage figure below includes EF migration scaffolding. The corrected filter on these same reports
gave 4,032/4,364 lines (92.4%) with Migrations at 354/444 (79.7%, failed). See the
[platform review](../platform-review/README.md) for subsequent measurements including the failed Worker growth check.
Azure resource sizes can increase independently of local benchmark limits.

## Local verification

- Release build, repository rule checks, memory configuration check, allocation gate and compiled model regeneration. The migration SQL was applied twice to a fresh database. The history contained exactly the three intended migrations.
- Chromium against the HTTPS proxy with separate browser contexts, including a 390-pixel mobile viewport. The test used a development certificate exception. A separate HTTPS workload validated the certificate against the constrained CA. Mailpit delivered the link, explicit confirmation created no session in either browser, password sign-in succeeded and SMS simulator enrollment produced a host cookie. The encrypted queue drained. No external recipients were used.
- Testcontainers covered parallel single-use verification, cross-host enrollment, cooldown, supersession, exhaustion, expiry and cleanup, protected history, role restrictions, credential rotation, contact replacement, quarantine, switch-off, SMS exhaustion and database limiter denial. The hashing gate test held one permit, observed overload rejection, verified readiness and advanced the credential revision while sign-in was in flight. The stale login was rejected.
- [Plan capture](plans.txt) uses the actual C# SQL templates with synthetic constants and PostgreSQL EXPLAIN. The run used a million seeded users with matching verified contacts, 50,000 challenges, deliveries and counters each and 10,000 quarantine entries. The temporary additional rows are rolled back. Contact resolution used the verified and pending indexes. Challenge consume used primary keys, the limit upsert used its unique key, and claim and cleanup used due and expiry indexes. These plans show access paths. They do not measure execution time or every possible data distribution.

## Query budgets

Counts are per service operation. Tests count completed Npgsql query spans, excluding physical connection opens and the test harness's independent delivery reads. A browser request with an existing cookie has a separate one-command revision check. The Stage 2 test sink has its own independent polling path.

| Operation | Budget | Observed |
| --- | ---: | ---: |
| Password success, wrong, unknown, rehash, locked, disabled, closed | 2 | 2 |
| Enrollment and private guidance | 2 | 2 |
| Verify email | 1 | 1 |
| Phone issue and sign-in request | 2 | 2 |
| Phone consume and activation | 2 | 1 |
| Password reset issue and completion | 2 each | 2 each |
| Add or replace contact, start and confirm | 1 each | 1 each |
| Account delivery, 1, 10 or 50 items | 2 | 2 |
| Empty worker poll | 1 | 1 |
| Bounded expiry sweep | 1 | 1 |

## Reproduction

From the repository root, use an isolated local project and the [HTTPS setup](../../local-https.md). Local account links use port 8443. The static edge network reserves 172.30.73.0/29. Only Caddy at 172.30.73.3 and loopback are trusted for forwarded headers in Local.

```sh
dotnet build Sankrav.Identity.slnx -c Release
dotnet test --solution Sankrav.Identity.slnx -c Debug -- --coverage --coverage-output-format cobertura --results-directory "$PWD/TestResults"
python3 scripts/quality/check-coverage.py --min-total 90 --min-assembly 90
docker compose -p sankrav-account-local --profile https up -d --build
uv run --with playwright python scripts/perf/account-browser.py
python3 scripts/perf/account-load.py
```

The browser script requires Playwright Chromium or a compatible executable in `PLAYWRIGHT_CHROMIUM_EXECUTABLE`. For the volume plans, use the disposable local database only.

```sh
docker compose -p sankrav-account-local run --rm --no-deps --entrypoint dotnet identity-migrate /app/Sankrav.Identity.Migrations.dll seed-volume --accounts 1000000
docker compose -p sankrav-account-local exec -T identity-postgres psql -U postgres sankrav_identity <<'SQL'
INSERT INTO account_contact(id,actor,kind,original,normalized,notice,state,verified_at)
SELECT "Id","Id",'email',"Email","NormalizedEmail",'\x00','verified',now() FROM "AspNetUsers"
WHERE "Id"::text LIKE '30000000-0000-0000-0000-%' ON CONFLICT DO NOTHING;
ANALYZE account_contact;
SQL
python3 scripts/perf/account-plans.py
```

## Service measurements

The final local Debug test run passed 129 tests, including 34 PostgreSQL integration cases. Aggregate handwritten line coverage was 94.7%. Each production assembly exceeded 90%. The normal Release build had no warnings or errors. These checks are local. Stage 3 has no published branch or GitHub Actions result.

With coverage enabled, AccountLoadTests reported the following durations in milliseconds. The fixture uses a disposable PostgreSQL database with a small number of accounts. The three password outcomes alternate. The 80 hash timings include 20 additional enrollments.

| Operation | Samples | Median | p95 | p99 |
| --- | ---: | ---: | ---: | ---: |
| Password success | 20 | 32.31 | 33.31 | 33.62 |
| Wrong password | 20 | 32.35 | 33.23 | 33.46 |
| Unknown user | 20 | 32.35 | 32.89 | 33.00 |
| Hashing | 80 | 30.45 | 31.00 | 31.60 |
| Sign-in excluding measured hashing | 60 | 1.83 | 3.02 | 3.71 |
| Email code verification | 20 | 1.66 | 3.67 | 3.80 |

Process-wide allocation deltas averaged 41,149 bytes per sign-in and 30,035 per verification. These include instrumentation and concurrent process activity. Current-thread measurements over 10,000 operations were 2,656 bytes for email normalization with validation and 192 bytes for a proof digest. The tests enforce limits of 4,096 and 1,024 bytes respectively. The four-entry development fixture cannot predict production blocklist memory. Re-measure with the supplied dataset before production approval.

## Review and remaining evidence

- Account requests sort limit keys before the upsert. Credential operations acquire the subject before modifying proofs and contacts. The password result checks the observed revision, state, lockout and verified contact again after hashing. No connection is held during hashing or a network send. No per-user database session settings or product client authority are introduced.
- Issuance supersedes pending proofs and removes their queued payloads. Verification is single-use. A worker that already holds decrypted bytes can race a superseding transaction. An external provider may also accept a message just before a crash. Recheck delivery coordination and provider idempotency before real traffic. A superseded code must remain unusable.
- The user-facing pages are intentionally minimal, owned Razor Pages. The initial language choice is English. Final policy text, localization, full account management and MFA are Stage 5 work. Stage 4 must supply trusted client identity. Stage 6 owns durable session and product propagation. Stage 7 owns reviewed recovery. Do not expose the reconciliation or protection methods as anonymous endpoints.
- Review pending-registration retention, stale claims on destinations, comparable work on reset requests, parallel contact swaps, delivery-provider outage behavior and telemetry redaction with the security owner. Repeat the load test with an approved production dataset, concurrent hash saturation and sustained traffic beyond expiry windows. Require memory headroom, stable table sizes, independent review and CI before marking Stage 3 complete.

## HTTPS workload and memory

[Initial run](load-before-validation.json) and [final run](load-final.json) used the same paced workload against the local million-contact database. Each ran 40 journeys over 200 seconds with one enrollment, one Mailpit code verification, one successful login and one failed login per journey. Each POST used a warmed HTTPS connection. Measurements omit the form GET, user delay and mail polling. The runs differ in validation and worker changes and were taken at different times. They are unsuitable for attributing the entire change to FluentValidation.

| Operation | Initial p95 ms | Final median ms | Final p95 ms | Final p99 ms | Final sequential POSTs/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| Email enrollment | 77.76 | 46.78 | 56.10 | 64.98 | 22.90 |
| Verification | 12.08 | 8.09 | 13.17 | 40.37 | 109.86 |
| Password sign-in | 45.31 | 38.21 | 43.09 | 45.13 | 28.12 |
| Wrong password | 30.98 | 28.98 | 33.57 | 34.72 | 35.71 |

The last column is the reciprocal of mean POST time, excluding pacing. Actual traffic was 0.8 POSTs per second. With 40 samples the p99 is the maximum. Concurrent throughput and tail latency need a larger load test. Final normalization allocations increased from 536 to 2,656 bytes per operation after adding contact validators and remain under the 4,096-byte gate.

The final host cgroup peaked at 202,432,512 bytes (193.05 MiB) under its 256 MiB cap. The worker reached 134,217,728 bytes, its full 128 MiB cap, in both runs. The final worker cgroup reported 108 max events and zero OOM kills. This includes file-backed memory. At the closing check the worker accounted for 62,066,688 anonymous bytes and 57,352,192 file-backed bytes. The host and worker limits remain unchanged.

The queue was empty at every sample. In the final run counter rows grew from 70 to 162 and challenges from 48 to 87. The test duration is shorter than the one-hour counter and 24-hour verification-link windows. The separate fake-clock cleanup test passed. Stable long-run row counts and worker memory headroom remain unproven.
