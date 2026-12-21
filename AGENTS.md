# Sankrav Identity

Shared sign-in and account platform for Sankrav products. See [README.md](README.md) for local setup and use. Local `docs/` is not tracked and may be absent.

## Architecture

The .NET backend follows Domain → Application ← Infrastructure boundaries: business rules live in Domain and Application, with database and external integrations in Infrastructure. Identity Host provides OpenID Connect sign-in and the Razor customer portal. Worker handles background delivery and lifecycle processing. Admin serves the private operator API and Angular console. Publisher supports reviewed application publishing; Migrations owns database deployment. Shared Contracts, Client and ASP.NET Core libraries support product integrations. PostgreSQL stores platform state.

## Backend libraries

Package versions are managed centrally in `src/backend/Directory.Packages.props`; the SDK is pinned in `global.json`. Check project references and actual usage before adding or replacing a package.

- **ASP.NET Core Identity and OpenIddict:** accounts, authentication and the OpenID Connect server; **Microsoft.IdentityModel** handles token and protocol types.
- **EF Core and Npgsql:** PostgreSQL persistence, migrations and data access. **ASP.NET Core Data Protection** protects application data and persists its key ring.
- **WolverineFx:** application message handlers and background processing; **FluentValidation:** input validation; **ErrorOr:** typed operation results and errors.
- **Azure.Identity and Azure Key Vault Secrets:** cloud credentials and secret access. **MailKit:** mail delivery; **libphonenumber-csharp:** phone number handling; **System.Threading.RateLimiting:** request limits.
- **Serilog and OpenTelemetry:** structured logging, metrics and tracing. **Microsoft.CodeAnalysis** and Wolverine runtime compilation support build-time code generation.
- **xUnit v3, NSubstitute and ASP.NET Core MVC Testing:** tests and substitutes; **Testcontainers.PostgreSql:** isolated database integration tests; **JsonSchema.Net:** contract validation; **BenchmarkDotNet:** performance benchmarks. Microsoft Testing extensions provide coverage and test reports.

## Frontend libraries

The operator console uses **Angular** and TypeScript, with **Angular CDK** and **Spartan Brain** for UI primitives, the local `@identity/ui` workspace for shared controls, and **Lucide** for icons. **NgRx Signal Store**, Angular signals and **RxJS** manage state and asynchronous work; **Transloco** provides translations. **Bun** manages the workspace. **ESLint**, **Stylelint** and **Prettier** enforce quality; **Vitest**, **jsdom** and **Playwright** support unit and browser tests. See the frontend manifests and lockfile for exact dependencies and versions.

The common Identity theme is owned by `src/frontend/shared/ui`: reuse its tokens, controls, fonts and theme service for consistent light, dark, system and palette support. The Razor account portal uses synchronized copies of shared theme and brand assets and keeps its own browser preferences. After changing those assets, run `python3 scripts/dev/sync-account-assets.py`; use `--check` to verify synchronization.

## Working rules

If `.codegraph/` exists, use CodeGraph for symbol lookup and impact analysis. Follow:

@.agents/rules/maintainability.md
@.agents/rules/review.md

Keep the quality analyzer enabled, including for tests. Keep the precompiled EF Core model enabled; regenerate it with `bash scripts/db/regenerate-compiled-model.sh` after entity, mapping, EF Core or Npgsql changes. Container builds must pre-generate Wolverine handlers and retain static loading.

Run affected builds and tests. Run `python3 scripts/quality/check-limits.py` after changing analyzer, SDK or build settings, and `bash scripts/agents/check-agent-rules.sh` after changing this file or its rules.
