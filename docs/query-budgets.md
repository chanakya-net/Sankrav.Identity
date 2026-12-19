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

Authoritative Stage 4 query budgets enforced by `QueryBudgets` and `CommandMonitor` in `Sankrav.Identity.Integration.Tests`. Exceeding any budget fails tests and CI.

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

Authoritative Stage 5 query budgets enforced by `QueryBudgets` and `CommandMonitor` in `PortalQueryBudgetAndPlanTests`, `PortalMfaAndSecurityIntegrationTests`, and `PortalJourneysAndOidcIntegrationTests`. Exceeding any budget fails tests and CI.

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
