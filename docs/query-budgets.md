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
