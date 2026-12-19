# Account portal and MFA local evidence

19 December 2026 · Phase 1 Stage 5 · Local implementation on `feat/phase-1-stage-5-account-portal-and-mfa` (branched from `main` `1bbcebd`). Stage exit remains open pending independent security/UX reviews, physical mobile browser checks, live Azure test deployment/8-hour soak, and hosted CI.

## 1. Architecture, Portal & MFA Summary

- **Zero default Identity UI**: `Microsoft.AspNetCore.Identity.UI` is not referenced anywhere in `Directory.Packages.props` or `src/` (enforced by `PortalArchitectureAndBudgetTests.DefaultIdentityUiPackage_IsNotReferencedAnywhere`). All 12 customer journeys are server-rendered Razor Pages under `/Account/*` using progressive enhancement only (`account.css`, `portal.js`, `verify.js`, zero third-party CDNs or external fonts).
- **Customer journeys implemented**:
  - **Authentication & authorization helpers**: `/Account/SignIn`, `/Account/ContinueAs`, `/Account/Create`, `/Account/Verify`, `/Account/ForgotPassword`, `/Account/VerifyAdditional` (MFA sign-in + fresh-proof step-up), `/Account/AddEmail` (phone-only add-email inside product authorization).
  - **Account management**: `/Account` (Account home), `/Account/PersonalDetails`, `/Account/Security`, `/Account/Devices` (Devices & connected apps), `/Account/Review` (Account review entry with 3 labelled options; Stage 7 case processing intentionally deferred).
- **Authenticator MFA & recovery codes**:
  - RFC 6238 TOTP (6 digits, 30-second step, `±1` step drift window, replay step protection via `last_used_step`, HMAC-SHA1 per standard authenticator interoperability).
  - Enrollment starts with 0 DB writes (pending key held in short-lived Data-Protection token) and renders an inline SVG QR code via a zero-dependency pure C# QR encoder (`InlineQrSvgRenderer`) plus a copyable formatted Base32 manual key.
  - Confirmation executes as a single atomic `CredentialWriter` statement (`ConfirmMfaSql`): locks the user row, inserts the active `account_factor` with AES-GCM encrypted secret protected under a separate host-only key (`account-mfa-v1`), stores 10 single-use keyed-SHA-256 recovery code digests (`account_recovery_code`), enables `TwoFactorEnabled`, increments `security_revision` and rotates `SecurityStamp`, appends `['totp','mfa']` to the current durable session, and writes the security audit entry.
  - Password reset does **not** remove or weaken enrolled MFA. Regenerating recovery codes invalidates all unused codes from prior batches atomically.
  - Feature switches seeded in `PlatformSeeder`: `mfa_enrollment_available = true`, `mfa_customer_mandatory = false`, `passkeys = false` (passkey UI remains hidden).
- **Last-Method Guard**:
  - Single locked statement (`CredentialWriter.RemoveSignInMethodSql`) evaluates remaining verified primary sign-in methods inside `FOR UPDATE OF u`.
  - Authenticator TOTP is strictly a second factor and **never** counts as a primary sign-in method.
  - Removing a password requires at least one verified phone; removing a verified email requires another verified email + password or a verified phone; removing a verified phone requires another verified phone or a verified email + password.
- **Fresh Proof & Assurance Matrix (`FreshProofPolicy`)**:
  - Evaluated purely in memory (0 extra DB round trips) from the already-validated session cookie state (`AccountCookie.ValidatePrincipal` 1-trip SQL).
  - Default freshness window: `300` seconds (`5` minutes, `PortalOptions.RecentAuthenticationSeconds`).

| Sensitive Operation | Fresh Proof (`<= 5 min`) | Requires `mfa` AMR when MFA enrolled |
|---|:---:|:---:|
| `ChangePassword` | Yes | Yes |
| `EnrollAuthenticator` | Yes | No (first enrollment) |
| `RegenerateRecoveryCodes` | Yes | Yes |
| `RemoveAuthenticator` | Yes | Yes |
| `AddOrChangeContact` | Yes | Yes |
| `RemoveSignInMethod` | Yes | Yes |
| `SignOutEverywhere` | Yes | No |
| `ViewSecurityDetails` | No | No |

- **Continue As, Shared-Device Mode, and Phone-Only Add Email**:
  - **Continue As** (`/Account/ContinueAs`): when signed in on one product and authorizing a second product with no active client binding for the current session, the user is shown the masked identity and trusted product display name and must explicitly confirm Continue or Switch Account (never silent cross-product authorization).
  - **Shared-device mode**: triggered by `shared_device=true` or `ClientRegistration.SharedDeviceDefault`. Forces fresh authentication every time, issues a non-persistent `shared` session cookie, and reveals zero prior customer name, email, or phone (`login_hint` suppressed).
  - **Add Email inside authorization** (`/Account/AddEmail`): phone-only users authorizing a client requiring verified email (`required_verified_email=true`) verify a new email via Stage 3 `ProofPurpose.Change` under the exact same immutable `sub`, then resume `/connect/authorize`. Cancelling redirects safely to the client's registered `redirect_uri` with `error=contact_required` and `state`.
- **Devices & Connected Apps on Stage 6-aligned `ISessionService`**:
  - Backed by `identity_provider_sessions` with `ProviderSessionStore` keyset pagination (`ix_identity_provider_sessions_actor_active`, page limit `<= 50` sessions) and bound products from `identity_session_client_bindings`.
  - Supports Sign out here, Sign out another device, and Sign out everywhere (requires explicit confirmation checkbox + fresh proof, bumps `security_revision` via `CredentialWriter`, revokes all provider sessions and client bindings, and shows pending product-session propagation notice for Stage 6 back-channel logout).
  - When session data is unavailable, `/Account/Devices` renders an explicit `503 Service Unavailable` error state — never an empty list.
- **Localization (All 9 Supported Product Locales)**:
  - Verified identical locale set across `Sankrav.Retail` and `Sankrav.Garage`: `en-IN` (default), `hi-IN`, `ta-IN`, `te-IN`, `bn-IN`, `ml-IN`, `kn-IN`, `mr-IN`, `gu-IN`.
  - Resolution order: `?lang=` query / `ui_locales` -> `sankrav_lang` cookie -> authenticated user's saved `Language` -> `Accept-Language` -> `en-IN`.
  - Embedded JSON bundles are loaded lazily per culture on first request (`ConcurrentDictionary<string, FrozenDictionary<string, string>>`) and also localize email and SMS verification/reset/notice templates via `ProofIssuer`.

## 2. Query Budgets (Spec §13.4 / PM1)

All Stage 5 budgets are defined in [docs/query-budgets.md](../../query-budgets.md) and enforced by `QueryBudgets` and `CommandMonitor` in `PortalQueryBudgetAndPlanTests`, `PortalMfaAndSecurityIntegrationTests`, and `PortalJourneysAndOidcIntegrationTests`.

| Operation | Budget (DB trips) | Measured | Notes |
|---|---:|---:|---|
| `GET /Account/SignIn` (unauthenticated) | 0 | 0 | Cached registry display name + lazy locale bundle |
| `GET /Account/Create` (unauthenticated) | 0 | 0 | Cached registry display name |
| `GET /Account/ContinueAs` (authenticated) | 1 | 1 | Cookie validation CTE carries masked identity & binding |
| `GET /Account` (Account home) | 2 | 2 | 1 validation + 1 projected overview query |
| `GET /Account/PersonalDetails` | 2 | 2 | 1 validation + 1 projected profile/contact query |
| `GET /Account/Security` | 2 | 2 | 1 validation + 1 projected methods/MFA/alerts query |
| `GET /Account/Devices` | 2 | 2 | 1 validation + 1 keyset sessions/bindings query |
| `POST /Account/Security?handler=BeginMfa` | 1 | 1 | Validation only; secret in protected token (0 DB writes) |
| `POST /Account/Security?handler=ConfirmMfa` | 2 | 2 | 1 validation + 1 atomic `ConfirmMfaSql` CTE |
| `POST /Account/VerifyAdditional?handler=Totp` | 2 | 2 | Trip 1 limits+factor; Trip 2 step+session+audit |
| `POST /Account/VerifyAdditional?handler=Recovery` | 2 | 2 | Trip 1 limits+consume; Trip 2 session+notice+audit |
| `POST /Account/Security?handler=RemoveMethod` | 2 | 2 | 1 validation + 1 locked Last-Method Guard CTE |
| `POST /Account/PersonalDetails?handler=Profile` | 2 | 2 | 1 validation + 1 profile update + event + audit |
| `POST /Account/AddEmail` (start & verify) | 2 / 2 | 2 / 2 | 1 validation + Stage 3 challenge / verify batch |
| `POST /Account/Devices` (sign out here / device / all) | 2 | 2 | 1 validation + 1 revocation CTE |
| Fresh-proof evaluation (`FreshProofPolicy`) | 0 extra | 0 | Evaluated in memory from validated session state |

## 3. Execution Plans (Spec §13.4 / PM2 / PM3)

Captured via `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` in `PortalQueryBudgetAndPlanTests` against seeded volume tables (`AspNetUsers`, `account_contact`, `account_factor`, `account_recovery_code`, `identity_provider_sessions`, `identity_session_client_bindings`, `account_audit`). **Zero sequential scans** on any growing table across all 7 plans.

| Query | Archived Plan | Execution Time | Primary Index Paths |
|---|---|---:|---|
| Cookie + durable session validation | [portal-cookie-validate.json](plans/portal-cookie-validate.json) | 0.145 ms | `identity_provider_sessions_pkey`, `PK_AspNetUsers`, `PK_identity_session_client_bindings`, `contact_owner`, `contact_login` |
| Personal details projection | [portal-personal-details.json](plans/portal-personal-details.json) | 0.066 ms | `PK_AspNetUsers`, `contact_owner` |
| Security overview + keyset alerts | [portal-security-overview.json](plans/portal-security-overview.json) | 0.111 ms | `PK_AspNetUsers`, `ux_account_factor_active_method`, `ix_account_recovery_code_actor_unused` (`Index Only Scan`), `contact_owner`, `ix_account_audit_actor_recorded_id` |
| Devices keyset pagination + bindings | [portal-devices-keyset.json](plans/portal-devices-keyset.json) | 0.183 ms | `ix_identity_provider_sessions_actor_active`, `PK_identity_session_client_bindings`, `ux_identity_client_registrations_client_id` |
| Single-use recovery code consume | [portal-recovery-consume.json](plans/portal-recovery-consume.json) | 0.170 ms | `PK_AspNetUsers`, `ux_account_recovery_code_active`, `ix_account_recovery_code_actor_unused` |
| Atomic Last-Method Guard removal | [portal-remove-method.json](plans/portal-remove-method.json) | 0.756 ms | `PK_AspNetUsers`, `contact_login`, `contact_owner`, `challenge_current`, `delivery_owner`, `identity_provider_sessions_pkey`, `ix_identity_provider_sessions_actor_active` |
| Atomic Sign Out Everywhere | [portal-signout-everywhere.json](plans/portal-signout-everywhere.json) | 0.253 ms | `PK_AspNetUsers`, `ix_identity_provider_sessions_actor_active`, `ix_identity_session_client_bindings_subject_session` |

## 4. Latency, Throughput, Allocation, Page Weight & Memory (Spec §13.4 / PM4–PM11)

### Page Weight Budget (Enforced by `PortalArchitectureAndBudgetTests`)
- **CSS**: `account.css` — `6,054 B` raw / **`1,811 B` gzipped** (budget `<= 20,480 B`, 8.8% of budget). Zero inline `style=` attributes across all Razor views.
- **JavaScript**: `portal.js` (`583 B` gzip) + `verify.js` (`563 B` gzip) — `2,943 B` raw / **`1,146 B` gzipped** (budget `<= 30,720 B`, 3.7% of budget).
- **External assets**: `0` third-party scripts, `0` external font or CDN requests.

### Allocation Benchmark Gate (`Sankrav.Identity.Benchmarks`, Release)
- `InlineQrSvgRender`: **`53,544 B/op`** (`67.09 µs/op`, limit `65,536 B/op`) — **PASS**
- `PortalLocaleLookup`: **`0 B/op`** (`0.05 µs/op`, limit `256 B/op`) — **PASS**
- `TotpVerify`: **`488 B/op`** (`1.42 µs/op`, limit `1,024 B/op`) — **PASS**
- Prior Stage 2 & 4 gates (`CleanRedaction` `0 B/op`, `SecurityHeaders` `0 B/op`, `OidcClaimsBuild` `664 B/op`, `OidcIdTokenSignRs256` `9,705 B/op`) — **ALL PASS**

### Live Docker Compose HTTPS Edge Load & 9-Locale Soak (`scripts/perf/portal-load-soak.py`)
Measured against `https://accounts.sankrav.test:8443` (Caddy TLS -> `identity-host` (`mem_limit: 256m`) -> PostgreSQL 17), 270 sequential full-TLS requests cycling across all 9 locales and all 6 primary screens:
- **Throughput**: **`73.88 req/s`** (single client, full TLS per request)
- **Sign-in page (`GET /Account/SignIn?lang=...`)**: p50 **`3.69 ms`**, p95 **`8.84 ms`** (budget `< 20 ms`), p99 **`30.10 ms`**
- **Authenticated portal mix (`/Account`, `/PersonalDetails`, `/Security`, `/Devices`, `/Review`)**: p50 **`3.85 ms`**, p95 **`6.34 ms`** (budget `< 50 ms`), p99 **`7.67 ms`**
- **Host container memory (`docker stats`, limit `256 MiB`)**:
  - Before soak: **`140.8 MiB / 256 MiB`** (55.0%)
  - After warming all 9 locales: **`141.8 MiB / 256 MiB`** (55.4%)
  - After 9-locale soak: **`145.3 MiB / 256 MiB`** (56.8% — `110.7 MiB` headroom)

### Real Chromium Browser Verification, Mobile Profile & Browser Memory (`scripts/perf/portal-browser.py`)
Verified in headless Chromium (`Chromium 1234`, macOS ARM64) at low-end mobile viewport **`375 × 812`** against `https://accounts.sankrav.test:8443`:

| Screen | HTML Bytes | Asset Bytes | Chromium JS Heap | Landmarks / `h1` / Labels / SVG | Overflow (375px + 66-char name) |
|---|---:|---:|---:|---|---|
| `SignIn` | 3,585 B | 7,439 B | 10.26 MiB | Pass (`lang=en-IN`, `autocomplete=username/current-password`) | None (`false`) |
| `AccountHome` | 2,933 B | 7,439 B | 12.97 MiB | Pass | None (`false`) |
| `PersonalDetails` (all 9 locales) | 5,305 B | 7,439 B | 12.97 MiB | Pass (`<html lang>` matched all 9 locales) | None (`false`) |
| `Security` | 7,440 B | 7,439 B | 12.97 MiB | Pass | None (`false`) |
| `MfaEnroll` (inline SVG QR) | 12,237 B | 7,439 B | 16.82 MiB | Pass (`svg[role=img]` + `aria-label`, 10 recovery codes) | None (`false`) |
| `Devices` | 5,407 B | 7,439 B | 14.74 MiB | Pass | None (`false`) |
| `Review` | 4,943 B | 7,439 B | 14.74 MiB | Pass | None (`false`) |

- **WCAG 2.2 AA & UX checks verified in browser**:
  - Single `<h1>`, `<header>`, `<main id="main-content">`, and visible-on-focus skip link (`a.skip-link`) on every screen.
  - Zero unlabeled form inputs; every inline SVG carries `role="img"` and `aria-label` or `aria-hidden="true"`.
  - Error summary (`#error-summary[role=alert]`) automatically receives focus on validation errors.
  - Every response carries `Cache-Control: no-store` and `Referrer-Policy: no-referrer`; browser Back never resurrects cached credentials.
- **Shared-device two-person browser test**: Person A (`66`-char display name + email) signed into `/Account`; opening `garage-web-local` `/connect/authorize?...&shared_device=true` hid Person A completely (neither email nor name appeared anywhere in DOM) and signed Person B cleanly through to `https://garage.sankrav.test/api/identity/callback?code=...`.
- **Stage 3 & 4 Playwright regression suites**: both `scripts/perf/account-browser.py` (Mailpit + SMS simulator) and `scripts/perf/oidc-browser.py` (`0` CSP errors) passed cleanly against the Stage 5 host.

## 5. Security & Abuse Test Verification

- **MFA brute-force, lockout, step-up & replay**: `PortalMfaAndSecurityIntegrationTests`, `PortalReviewRemediationTests`, `PortalFollowUpRemediationTests`, and `PortalHardeningRemediationTests` verify dedicated MFA lockout columns (`mfa_failed_count`, `mfa_lockout_end_utc`, `mfa_lockout_level` on `"AspNetUsers"`) strictly separated from password lockout (`AccessFailedCount`, `LockoutEnd`, `LockoutLevel`): wrong passwords affect only password lockout and password reset clears password lockout unconditionally (preventing wrong-password DoS against MFA users), while 5 failed TOTP/recovery attempts trigger progressive exponential MFA lockout that neither interleaved valid password sign-ins nor password resets clear (`Errors.Portal.MfaLockedOutUntil` surfaces the exact IST deadline + `'lockout'` audit). They also verify password-only step-up stripping stale second-factor `amr` (preventing password-only MFA removal), recovery-code support during step-up, revision-checked pending MFA cookies invalidated on password reset, single-use TOTP step replay rejection, single-use recovery code consumption + invalidation on regeneration, and specific localized MFA security notices (`factor_added`, `factor_removed`, `recovery_used`).
- **Log & secret redaction**: `PortalRedactionAndSecretsTests` verifies `LogEventRedactor` strips `sharedKey`, `authenticatorSecret`, `totpCode`, `recoveryCode`, `recoveryCodes`, `stepUpToken`, and `otpauth://` URIs, and `AccountSecrets` uses distinct `account-mfa-v1` AES-GCM encryption separated from delivery payloads.
- **Role least privilege**: `DatabaseRolesAndGrantsTests` verifies `identity_worker_runtime` receives PostgreSQL `42501` (`permission denied`) on `account_factor`, `account_recovery_code`, and `identity_provider_sessions`, and `identity_host_runtime` has zero DDL privileges.
- **Protected token hardening**: `PortalArchitectureAndBudgetTests` verifies tamper rejection, expiry rejection, max return-token length enforcement, and exact registered `redirect_uri` checking on cancel redirects.

## 6. Verification & Remaining External Exit Gates

### Verified locally
- `dotnet build Sankrav.Identity.slnx --configuration Release` — **0 warnings, 0 errors**.
- `dotnet test --solution Sankrav.Identity.slnx --configuration Debug` — **291/291 passed** (`45` Domain, `42` Application, `65` Infrastructure, `1` Worker, `47` Host, `91` PostgreSQL Integration).
- `python3 scripts/quality/check-coverage.py --min-total 90 --min-assembly 90` — **92.2% total** (`11508/12476`), every production assembly >= 90.0%:
  - `Application` `97.0%`, `Contracts` `100.0%`, `Domain` `98.4%`, `Host` `90.4%`, `Infrastructure` `90.9%`, `Migrations` `93.3%`, `Worker` `92.5%`.
- `bash scripts/agents/check-agent-rules.sh`, `python3 scripts/quality/check-limits.py` (`IB1001`–`IB1006`), `bash scripts/perf/check-container-limits.sh` — **ALL PASS**.
- Precompiled EF Core model regenerated (`scripts/db/regenerate-compiled-model.sh`) and idempotent SQL migration double-applied cleanly (`scripts/db/verify-generated-script.sh`).
- `Sankrav.Retail` and `Sankrav.Garage` working trees remain completely unmodified.

### Remaining external / manual exit gates (cannot be verified locally)
- **Independent security & UX reviews**: owner review of the Fresh Proof assurance matrix, MFA recovery/reset semantics, and localized copy quality across all 9 Indian languages (native speaker review).
- **Physical mobile device & assistive technology checks**: real Android Chrome, iOS Safari, Firefox, Edge, and screen-reader (VoiceOver / TalkBack / NVDA) walkthroughs on physical hardware, plus physical App Links / Universal Links confirmation.
- **Azure test deployment, 8-hour soak & hosted CI**: live Azure deployment of Stage 5, sustained 8-hour multi-locale soak confirming flat memory and table growth, and hosted GitHub Actions CI run on push/PR.
