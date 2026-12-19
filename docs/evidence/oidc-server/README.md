# OIDC server and client registry local evidence

19 December 2026 · Phase 1 Stage 4 · Local implementation on `feat/phase-1-stage-4-oidc-server-and-client-registry` (branched from `main` `ed7c6c6`). Stage exit remains open pending external reviews, physical device App Links checks, and live Azure test deployment/soak.

## 1. Architecture & Protocol Hardening Summary

- **OpenIddict 7.10.1 server** configured for authorization code + PKCE `S256` only (`plain`, implicit, password, refresh token, and dynamic client registration are disabled).
- **Pinned issuer**: always read from `IdentityPlatform:IssuerUri`; never derived from incoming `Host` or forwarded headers. Discovery (`/.well-known/openid-configuration`) and JWKS (`/.well-known/jwks`) are served from pre-serialized UTF-8 memory buffers with zero database queries and honor `OidcServer:JwksCacheSeconds` in `Cache-Control`.
- **Client registry extension (`identity_client_registrations`)**: strict 1:1 foreign key to `OpenIddictApplications`, CHECK constraints for `product`, `platform`, `environment`, `client_type`, and exact HTTPS non-loopback non-wildcard URIs. Reviewed per-environment seed files (`local.json`, `test.json`, `production.json`) define 7 clients per environment (Retail web/Android/Apple, Garage web/Android, Stub web/native). Licensing Admin and Garage Apple are excluded. `identity_host_runtime` has `SELECT` and column-level `UPDATE (disabled, updated_by, updated_at_utc)` only — PostgreSQL rejects edits to `redirect_uris`/`scopes` (`42501`). Reseeding preserves emergency-disabled flags and deactivates clients removed from the seed file.
- **Trusted product display name & Chromium CSP**: authorization redirects pass only a validated local `returnUrl` to Stage 3 `/Account/SignIn`, `/Account/Create`, and `/Account/Verify`. The page resolves the display name strictly from the cached server-side client registry and scopes `form-action 'self' <registered-callback-origin>` only when `redirect_uri` matches a registered URI for that active client. Verified end-to-end in real Playwright Chromium (`scripts/perf/oidc-browser.py`).
- **Stable subject, explicit `amr`, & scope-gated claims**: `ImmutableSubjectProvider` emits `account.Id.ToString("D")` as immutable `sub`. Missing `amr`, `sid`, or `auth_time` on cookies or authorization codes is rejected (never defaulted to `"password"`). `OidcClaimsBuilder` + `NormalizeIdentityTokenHandler` validate every ID token against Stage 1 `identity.schema.json`, emit `amr` as a JSON array, emit `email_verified`/`phone_number_verified` explicitly, and guard against forbidden product-authority claims (`tenant`, `role`, `roles`, `membership`, `subscription`, `licence`, `license`, `admin`, `permissions`).
- **A12 revision/status & per-session replay isolation**: `OidcRedemptionContext` verifies active account status, matching `security_revision`, and unrevoked `(session_id, client_id)` binding inside the same database statement that conditionally marks the authorization code redeemed. Authorization code replay revokes only the replayed session's binding (leaving other sessions for the same account intact), and later redemptions never clear `revoked_at_utc`.
- **Reauthentication anti-loop**: `OidcReauthChallenge` uses a Data-Protection-signed single-use cookie bound to `(client_id, state, prior_sid, requested_at)` so `max_age=0` and `prompt=login` complete cleanly after one fresh sign-in and unmet `acr_values` returns `unmet_authentication_requirements` to the verified callback without looping.
- **PM6 non-code token storage decision**: `SuppressNonCodeTokenStorageHandler` sets `CreateTokenEntry = false` and `PersistTokenPayload = false` for `id_token` and `access_token` during OpenIddict token generation. Only single-use authorization codes are persisted in `OpenIddictTokens`, cutting redemption from 3 DB round trips to 2 while preserving replay detection. Verified `0` non-code rows in both integration tests and live Docker PostgreSQL.
- **Signing key rotation, overlap enforcement & emergency denial (A19 / PM3)**: `SigningKeyManager` and Migrations CLI (`list-keys`, `register-next-key`, `promote-key`, `retire-key`, `deny-key`) enforce `KeyOverlapHours`, guard `deny --replacement` against non-`Next` replacements, enforce at most one `Current` key via partial unique index `uq_identity_key_references_single_current`, prevent reinstating `Denied` keys via the `immutable_denied_signing_key` trigger, fail closed / retain last verified key set on DB outage (never resurrecting a denied key), and notify sibling replicas via `CROSS JOIN LATERAL pg_notify`.
- **Bounded cache & telemetry cardinality**: `ClientRegistryCache` uses a bounded snapshot (`LIMIT ClientCacheMaxEntries`) refreshed asynchronously on `pg_notify` with TTL fallback so unknown client IDs cause 0 DB queries, never evict registered clients, and record `"unknown"` in metrics. `ClientSecretCache` enforces TTL expiration and throttled refresh on mismatch so rotated client secrets take effect without restart. Redemption latency and outcome metrics are recorded in `ApplyTokenResponseContext` after code consumption and signing complete.

## 2. Query Budgets (Spec §13.4 / PM1)

All budgets are enforced in [QueryBudgetInfrastructure.cs](../../tests/backend/sankrav-identity/integration/Sankrav.Identity.Integration.Tests/QueryBudgetInfrastructure.cs) and [OidcProtocolIntegrationTests.cs](../../tests/backend/sankrav-identity/integration/Sankrav.Identity.Integration.Tests/OidcProtocolIntegrationTests.cs).

| Operation | Stage 1 Baseline | Stage 4 Budget | Measured | Notes |
|---|---:|---:|---:|---|
| `/.well-known/openid-configuration` | 0 | 0 | 0 | Pre-serialized UTF-8 memory cache |
| `/.well-known/jwks` | 0 | 0 | 0 | Pre-serialized RSA JWKS memory cache |
| Disabled client reject (`/connect/authorize` & `/connect/token`) | n/a | 0 | 0 | Bounded snapshot `ClientRegistryCache` (`<= 256` entries) |
| Unknown client IDs (300 unique junk IDs) | n/a | 0 | 0 | Answered from bounded snapshot; zero cache evictions |
| `/connect/authorize` without account cookie | n/a | 0 | 0 | Cached client check + redirect to `/Account/SignIn` |
| `/connect/authorize` with active cookie | 2 | 2 | 2 | 1 cookie check + 1 batched authorization/code write |
| `/connect/token` code redemption (confidential & public) | 3 | 2 | 2 | Trip 1 joined read by `ReferenceId`; Trip 2 conditional consume + session binding CTE |
| `/connect/token` code replay detection & revocation | n/a | 2 | 2 | Trip 1 joined read; Trip 2 set-based per-session revoke + audit CTE |
| `ClientRegistrySeeder.SeedEnvironmentAsync` (7 clients) | n/a | 1 batch | 1 | Single `UNNEST` CTE upsert + removed-client deactivation + `pg_notify` |
| `OidcTokenPruner.PruneExpiredChunkAsync` | n/a | 1 per chunk | 1 | Single `ctid` + `MATERIALIZED` + `LATERAL` chunked delete |

## 3. Execution Plans & Library Index Audit (PM4 / PM5)

Captured via `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` in `OidcExecutionPlanAndLoadTests` against seeded volume tables (`AspNetUsers`, `OpenIddictAuthorizations`, `OpenIddictTokens`, `identity_session_client_bindings`). Zero sequential scans on any growing table.

| Query | Archived Plan | Execution Time | Primary Access Paths |
|---|---|---:|---|
| Authorize batched write | [oidc-authorize-write.json](plans/oidc-authorize-write.json) | 0.507 ms | `ModifyTable(OpenIddictAuthorizations)`, `ModifyTable(OpenIddictTokens)` |
| Redemption Trip 1 read (by `ReferenceId`) | [oidc-redemption-read.json](plans/oidc-redemption-read.json) | 0.120 ms | `Index Scan` on `IX_OpenIddictTokens_ReferenceId`, `PK_OpenIddictAuthorizations`, `PK_AspNetUsers`, `contact_owner`, `PK_identity_session_client_bindings` |
| Redemption Trip 2 write | [oidc-redemption-write.json](plans/oidc-redemption-write.json) | 0.177 ms | `Index Scan` on `PK_AspNetUsers`, `PK_identity_session_client_bindings`, `PK_OpenIddictTokens`; `ModifyTable` on `OpenIddictTokens` & `identity_session_client_bindings` |
| Replay revocation & audit | [oidc-replay-revoke.json](plans/oidc-replay-revoke.json) | 0.168 ms | `Index Scan` on `PK_OpenIddictAuthorizations`, `IX_OpenIddictTokens_AuthorizationId`, `PK_identity_session_client_bindings`; `ModifyTable` on `account_audit` |
| Bounded pruning chunk | [oidc-prune-chunk.json](plans/oidc-prune-chunk.json) | 0.735 ms | `Index Scan` on `ix_openiddict_tokens_expiration_id` & `ix_openiddict_authorizations_prune`; `Index Only Scan` on `IX_OpenIddictTokens_AuthorizationId`; `Tid Scan` deletes |

**Library index & schema audit (`20261219125952_OidcRegistryAndSessions`, `20261219151656_AddSigningKeyVerifiedAtUtc`)**:
- Added partial unique index `uq_identity_key_references_single_current` on `identity_key_references ((1)) WHERE state = 'Current'`.
- Added partial index `ix_openiddict_tokens_expiration_id` on `"OpenIddictTokens" ("ExpirationDate", "Id") WHERE "ExpirationDate" IS NOT NULL`.
- Added partial index `ix_openiddict_authorizations_prune` on `"OpenIddictAuthorizations" ("CreationDate", "Id") WHERE ("Type" = 'ad_hoc' OR "Status" <> 'valid')`.
- Retained OpenIddict's `IX_OpenIddictTokens_ReferenceId`, `IX_OpenIddictTokens_AuthorizationId`, and `PK_OpenIddictTokens`.

## 4. Latency, Throughput, Allocation & Container Memory (PM7 / PM8 / PM9)

### In-process PostgreSQL concurrent load smoke (`OidcExecutionPlanAndLoadTests`, 6 concurrent workers × 20 flows = 120 measured flows)
- **Authorize p95**: `7.15 ms`
- **Code redemption**: median `3.47 ms`, p95 `7.03 ms` (budget `< 100 ms`), p99 `7.72 ms`
- **Throughput**: `772.11 flows/s`

### Live Docker Compose HTTPS edge (`https://accounts.sankrav.test:8443` via Caddy + Host + PostgreSQL 17)
- **Real Chromium browser test (`scripts/perf/oidc-browser.py`, Chromium 1259)**: completed account creation, Mailpit email verification, `/connect/authorize` -> `/Account/SignIn` (`form-action 'self' https://stub.sankrav.test` verified, trusted display name `Sankrav Stub Web` verified) -> form POST -> `/connect/authorize` -> `https://stub.sankrav.test/signin-callback` with `0` `form-action` CSP errors -> back-channel `/connect/token` redemption; confirmed unregistered `redirect_uri` leaves `form-action 'self'` unchanged.
- **Synthetic probe (`scripts/perf/oidc-probe.py`, cold first flow)**: `56.95 ms` redemption (`issuer=https://accounts.sankrav.test:8443`, `clientId=stub-web`, `status=ok`).
- **50-flow warm HTTPS soak**:
  - Authorize: p50 `12.17 ms`, p95 `15.04 ms`
  - Code redemption: p50 `11.87 ms`, p95 `17.31 ms` (budget `< 100 ms`), max `26.71 ms`
- **Live PostgreSQL check**: `51` `authorization_code|redeemed` rows, `0` non-code token rows.
- **Container memory (`docker stats` under `mem_limit: 256m` Host / `128m` Worker)**:
  - `identity-host`: `101.1 MiB` idle -> `134.8 MiB` (52.64%) after 50-flow soak -> `164.5 MiB` (64.26%) after 19 back-to-back Argon2id sign-ins + OIDC flows (all well under `256 MiB`).
  - `identity-worker`: `88.69 MiB`–`106.3 MiB` / `128 MiB`.

### Allocation benchmark gate (`Sankrav.Identity.Benchmarks`, Release)
- `OidcClaimsBuild`: `664 B/op` (`0.49 us/op`, limit `1024 B/op`) — PASS
- `OidcIdTokenSignRs256`: `9705 B/op` (`715.20 us/op`, limit `16384 B/op`) — PASS
- Platform baselines (`CleanRedaction` `0 B/op`, `SecurityHeaders` `0 B/op`, `Structured Redact` `624 B/op`, `Sensitive Redact` `1488 B/op`) — PASS

## 5. Reviewed Client Registry Matrix

Every environment file (`Seed/Clients/{local,test,production}.json`) validates against Stage 1 `tests/contracts/v1/client.schema.json`. Product clients are enabled in `local` and disabled in `test` and `production` until Phase 2/3 product cutover; `stub-web` and `stub-native` are enabled in `local` and `test` and disabled in `production`.

| Client Pattern | Product | Platform | Type | Owner | Local | Test | Production |
|---|---|---|---|---|---|---|---|
| `retail-web-*` | `retail` | `web` | `confidential` | `retail-engineering` | enabled | disabled | disabled |
| `retail-android-*` | `retail` | `android` | `public` | `retail-mobile` | enabled | disabled | disabled |
| `retail-apple-*` | `retail` | `apple` | `public` | `retail-mobile` | enabled | disabled | disabled |
| `garage-web-*` | `garage` | `web` | `confidential` | `garage-engineering` | enabled | disabled | disabled |
| `garage-android-*` | `garage` | `android` | `public` | `garage-mobile` | enabled | disabled | disabled |
| `stub-web` | `stub` | `web` | `confidential` | `identity-platform` | enabled | enabled | disabled |
| `stub-native` | `stub` | `native` | `public` | `identity-platform` | enabled | enabled | disabled |

## 6. Verification & Remaining External Exit Gates

### Verified locally
- `dotnet build Sankrav.Identity.slnx --configuration Release` — `0` warnings, `0` errors.
- `dotnet test --solution Sankrav.Identity.slnx --configuration Debug` — **255/255 passed** (`44` Domain, `37` Application, `63` Infrastructure, `1` Worker, `36` Host, `74` PostgreSQL Integration).
- `python3 scripts/quality/check-coverage.py --min-total 90 --min-assembly 90` — **92.7% total** (`8005/8633`), every production assembly >= 90% (`Application` 98.1%, `Contracts` 100.0%, `Domain` 98.2%, `Host` 91.3%, `Infrastructure` 91.4%, `Migrations` 93.5%, `Worker` 92.5%).
- `bash scripts/agents/check-agent-rules.sh`, `python3 scripts/quality/check-limits.py`, `bash scripts/perf/check-container-limits.sh` — all PASS.
- Compiled EF Core model regenerated cleanly; idempotent migration SQL double-applied and verified with `scripts/db/verify-generated-script.sh`.
- Local Docker Compose HTTPS stack verified with `scripts/perf/verify-stack.py`, `scripts/perf/verify-runtime.py`, `scripts/perf/oidc-probe.py`, and real Chromium Playwright `scripts/perf/oidc-browser.py`.

### Remaining external exit gates (cannot be verified locally)
- **Physical device verification**: Android App Links (`assetlinks.json`) and Apple Universal Links (`apple-app-site-association`) on physical Android/iOS hardware (A03 / A04 / A23).
- **Azure test deployment & 8-hour soak**: live Azure deployment of Stage 4, sustained 8-hour OIDC soak with pruning verifying flat `OpenIddictTokens`/`OpenIddictAuthorizations` table sizes and stable managed heap, and hosted GitHub Actions CI run on push/PR.
- **Independent owner sign-offs**: security review of OIDC protocol/PKCE/replay/key-denial paths, and Retail/Garage owner review of registered client metadata.
