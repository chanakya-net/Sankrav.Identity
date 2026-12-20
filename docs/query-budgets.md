# Identity platform completion query budgets

The following changes supersede the historical stage tables below. `QueryBudgetInfrastructure.cs`
is the executable limit. Production counters and SQL plans remain the basis for tuning.

| Path | Prior limit | Current limit | Reason |
| --- | ---: | ---: | --- |
| Authorization without / with cookie | 0 / 2 | 1 / 3 | Read committed client and policy controls before admission |
| Code redemption and replay | 2 | 4 | Check registration authority and credential readiness before conditional consumption |
| Disabled client | 0 | 2 | Check current admission and the in-flight redemption boundary |
| Sign-in and creation with client context | 0 | 1 | Check current admission for the supplied return context |
| Continue as current customer | 1 | 2 | Revalidate the requesting client |
| TOTP and recovery code | 2 | 3 | Include the continuation admission check |
| Add and verify contact | 2 | 3 | Include the continuation admission check |
| Batch Status | 1 | 1 | Keep a single read, including the lifetime policy |
| Session expiry | 1 | 1 | Use independent partial indexes for natural and policy expiry |
| Product review response | 1 | 1 normally, 2 on possible receipt race | One fresh snapshot resolves a concurrent duplicate or true stale revision |

The optional passkey pilot adds a switch check when sign-in presents that option. The default pilot is off.
See [local measurements](evidence/platform-completion/README.md) for latency, throughput and limitations.

# Stage 2 Query Budgets (Spec §13.4 / PM1 / PM10)

Single authoritative Stage 2 query budget table enforced by `QueryBudgets` in `Sankrav.Identity.Integration.Tests`. Exceeding any budget fails the test suite and CI build.

| Operation | Budget (DB round trips) | Measured | Mechanism |
|---|---:|---:|---|
| Persisted Data Protection ring refresh | 1 | 1 | Single projection for all encrypted key rows, excludes key creation |
| Liveness probe (`/health/live`) | 0 | 0 | Process-only JSON response |
| Discovery document (`/.well-known/openid-configuration`) | 0 | 0 | Pinned issuer JSON cached in memory (`CachedDiscoveryDocumentService`) |
| Readiness probe, uncached (`/health/ready`) | 1 | 1 | Single SQL scalar returning connectivity + required `__EFMigrationsHistory` ID |
| Readiness probe, cached (within 5s window) | 0 | 0 | Single-entry `ReadinessCache` with 5s TTL |
| Delivery sink send (email / SMS) | 1 | 1 | Single EF Core insert |
| Delivery sink list (`/internal/test-sink/messages`) | 1 | 1 | Bounded `AsNoTracking()` query |
| Feature switches list (`/internal/platform/switches`) | 1 | 1 | `AsNoTracking()` ordered query |
| Feature switch update (`PUT /internal/platform/switches/{name}`) | 2 | 2 | 1 read + 1 batched write (switch + audit row) |
| Seed fixtures (`PlatformSeeder.SeedFixturesAsync`) | 4 (1 per entity type) | 4 | Set-based `INSERT ... ON CONFLICT DO UPDATE` per entity type |

## Stage 4 OIDC Server & Client Registry Query Budgets (Spec §13.4 / PM1)

Historical Stage 4 query budgets enforced by `QueryBudgets` and `CommandMonitor` in `Sankrav.Identity.Integration.Tests`. Exceeding any budget fails tests and CI.

| Operation | Stage 1 Baseline | Stage 4 Budget | Measured | Mechanism |
|---|---:|---:|---:|---|
| Discovery document (`/.well-known/openid-configuration`) | 0 | 0 | 0 | Pre-serialized UTF-8 bytes in `CachedDiscoveryDocumentService` |
| JWKS document (`/.well-known/jwks`) | 0 | 0 | 0 | Pre-serialized RSA public JWKS bytes in `ServerCredentials` |
| Disabled client rejection (`/connect/authorize` or `/connect/token`) | n/a | 0 | 0 | Bounded in-memory `ClientRegistryCache` (`<= 256`, `pg_notify` + 30s TTL) |
| Authorize without account cookie (`/connect/authorize` -> `/Account/SignIn`) | n/a | 0 | 0 | Cached client validation + local SignIn redirect without DB reads |
| Authorize with active cookie (issue authorization code) | 2 | 2 | 2 | 1 cookie revision/status/email check + 1 batched authorization+code CTE write |
| Authorization code redemption (`/connect/token`, confidential or public) | 3 | 2 | 2 | Trip 1 joined token+auth+account+contact read; Trip 2 conditional consume + session binding CTE; non-code token storage disabled (PM6) |
| Authorization code replay rejection & revocation (`/connect/token`) | n/a | 2 | 2 | Trip 1 joined read (sees redeemed status); Trip 2 set-based auth/token/binding revoke + audit CTE |
| Client registry seed (`ClientRegistrySeeder.SeedEnvironmentAsync`, 7 clients) | n/a | 1 batch | 1 | Single set-based `UNNEST` CTE upsert to `OpenIddictApplications` + `identity_client_registrations` + `pg_notify` |
| Protocol expiry pruning (`OidcTokenPruner.PruneExpiredChunkAsync`) | n/a | 1 per chunk | 1 | Single `ctid` + `MATERIALIZED` + `LATERAL` chunked delete (`<= 500` rows) |

## Stage 5 Account Portal & MFA Query Budgets (Spec §13.4 / PM1)

Historical Stage 5 query budgets enforced by `QueryBudgets` and `CommandMonitor` in `PortalQueryBudgetAndPlanTests`, `PortalMfaAndSecurityIntegrationTests`, and `PortalJourneysAndOidcIntegrationTests`. Exceeding any budget fails tests and CI.

| Operation | Budget (DB round trips) | Measured | Mechanism |
|---|---:|---:|---|
| `GET /Account/SignIn` (unauthenticated) | 0 | 0 | Product name resolved from bounded `ClientRegistryCache`; localized from lazy memory bundle |
| `GET /Account/Create` (unauthenticated) | 0 | 0 | Product name resolved from bounded `ClientRegistryCache` |
| `GET /Account/ContinueAs` (authenticated) | 1 | 1 | Single cookie validation CTE carries masked identifier, language, and active client binding |
| `GET /Account` (Account home) | 2 | 2 | 1 cookie validation + 1 projected profile/contact/MFA overview query |
| `GET /Account/PersonalDetails` | 2 | 2 | 1 cookie validation + 1 projected profile & contacts query |
| `GET /Account/Security` | 2 | 2 | 1 cookie validation + 1 projected methods, MFA, and recent alerts query (keyset-bounded) |
| `GET /Account/Devices` | 2 | 2 | 1 cookie validation + 1 keyset-paginated sessions + bound products query (`<= 50` rows) |
| `POST /Account/Security?handler=BeginMfa` | 1 | 1 | Cookie validation only; pending TOTP secret lives in short-lived Data-Protection token (0 DB writes) |
| `POST /Account/Security?handler=ConfirmMfa` | 2 | 2 | 1 cookie validation + 1 atomic CTE (insert factor, 10 hashed recovery codes, set `TwoFactorEnabled`, bump `security_revision`, preserve session + `amr`, audit) |
| `POST /Account/VerifyAdditional?handler=Totp` | 2 | 2 | Trip 1 limits + active factor read; Trip 2 replay-checked `last_used_step` update + durable session create + audit |
| `POST /Account/VerifyAdditional?handler=Recovery` | 2 | 2 | Trip 1 limits + conditional single-use recovery consume; Trip 2 durable session create + security notice + audit |
| `POST /Account/Security?handler=RemoveMethod` | 2 | 2 | 1 cookie validation + 1 `FOR UPDATE` atomic Last-Method Guard & removal CTE |
| `POST /Account/PersonalDetails?handler=Profile` | 2 | 2 | 1 cookie validation + 1 profile update + `ProfileChanged` event + audit CTE |
| `POST /Account/AddEmail` (start email verification) | 2 | 2 | 1 cookie validation + 1 Stage 3 contact challenge batch |
| `POST /Account/Verify` (confirm added email) | 2 | 2 | 1 cookie validation + 1 Stage 3 contact verify transaction |
| `POST /Account/Devices` (Sign out here / device / everywhere) | 2 | 2 | 1 cookie validation + 1 single-statement session/everywhere revocation CTE |
| Fresh-proof check on sensitive operations | 0 extra | 0 | Evaluated in-memory by `FreshProofPolicy` from already-validated session cookie state |

## Stage 6 Sessions, Status, Events & Logout Query Budgets (Spec §13.4 / PM1)

Authoritative Stage 6 query budgets enforced by `QueryBudgets` and `CommandMonitor` in `Stage6QueryBudgetAndPlanTests`, `Stage6StatusAndSignalsIntegrationTests`, `Stage6SessionsEventsLogoutIntegrationTests`, and `Stage6LifecycleAndKeyDrillTests`. Exceeding any budget fails tests and CI.

| Operation | Budget (DB round trips) | Measured | Mechanism |
|---|---:|---:|---|
| Event JWKS document (`GET /.well-known/event-jwks`) | 0 | 0 | Pre-serialized RSA public JWKS bytes in `EventJwksCache` (invalidated on key changes) |
| Product Status API (`POST /api/v1/status`, 1, 10, 50 items) | 1 (0 writes) | 1 | Single set-based `UNNEST` read joining `identity_session_client_bindings`, `identity_provider_sessions`, `AspNetUsers`, `identity_product_links`; auth derived in-memory with 0 DB trips |
| Product Signals API (`POST /api/v1/signals`, new or duplicate) | 1 | 1 | Single CTE checking `identity_signal_receipts`, upserting `identity_product_links`, and appending `account_audit` |
| Backend Session Termination (`POST /api/v1/sessions/terminate`) | 1 | 1 | Single caller-scoped CTE verifying `product`, revoking session + bindings, writing tombstone, emitting `SessionRevoked` excluding origin product + `pg_notify` |
| Sign out here / another device (`ISessionService.SignOutSessionAsync`) | 1 | 1 | Single CTE revoking target session + bindings, writing tombstone, advancing per-product stream counters, inserting outbox + `pg_notify` |
| Sign out everywhere (`ISessionService.SignOutEverywhereAsync`, 1, 10, 100 sessions) | 1 | 1 | Single locked `CredentialWriter.SignOutEverywhereSql` CTE bumping `security_revision` + `SecurityStamp`, revoking all active sessions, writing tombstones, emitting subject-wide `SecurityRevisionChanged` + `pg_notify` |
| Account disable / enable / close (`IAccountLifecycleService`) | 1 | 1 | Single locked `CredentialWriter.ExecuteRevisionTransitionAsync` CTE enforcing status/protection, revoking sessions, writing tombstones, emitting lifecycle events + `pg_notify` |
| Reconciliation Snapshot page (`GET /api/v1/snapshot`, up to 500 rows) | 1 | 1 | Single keyset-paginated read on `ux_identity_event_outbox_product_position`, streamed directly via `Utf8JsonWriter` to `IBufferWriter<byte>` |
| Worker lifecycle delivery cycle (`LifecycleEventDeliveryProcessor.ProcessBatchAsync`, 1–100 rows across products) | 2 | 2 | Trip 1 `SKIP LOCKED` priority-first claim via partial index `ix_identity_event_outbox_pending_claim` (all HTTP dispatch outside any DB tx); Trip 2 single set-based `UNNEST` result update |
| Operator outbox replay (`IEventOutboxAdminService.ReplayAsync`) | 1 | 1 | Single range update on `ux_identity_event_outbox_product_position` + audit + `pg_notify` |
| Outbox & tombstone cleanup chunk (`LifecycleEventDeliveryProcessor.CleanupExpiredAsync`, `<= 500` rows) | 1 | 1 | Single `ctid = ANY(ARRAY(...))` chunked delete via `ix_identity_session_tombstones_retain_until` and partial `ix_identity_event_outbox_delivered_cleanup` (never deletes `SessionRevoked` rows while their tombstone exists) |
| Session expiry sweep chunk (`ISessionExpirySweeper.ExpireDueSessionsAsync`, `<= 100` rows) | 1 | 1 | Single `FOR UPDATE SKIP LOCKED` + `ctid` CTE via partial `ix_identity_provider_sessions_active_expiry` emitting tombstones and `SessionRevoked` with bound `logout_client_ids` |
