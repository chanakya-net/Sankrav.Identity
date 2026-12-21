# Sankrav Identity

Shared sign-in and account platform for Sankrav products. See [README.md](README.md) for local setup and use. Local `docs/` is not tracked and may be absent.

## Architecture

The .NET backend follows Domain → Application ← Infrastructure boundaries: business rules live in Domain and Application, with database and external integrations in Infrastructure. Identity Host provides OpenID Connect sign-in and the Razor customer portal. Worker handles background delivery and lifecycle processing. Admin serves the private operator API and Angular console. Publisher supports reviewed application publishing; Migrations owns database deployment. Shared Contracts, Client and ASP.NET Core libraries support product integrations. PostgreSQL stores platform state.

## Backend NuGet packages

`src/backend/Directory.Packages.props` is the source of truth for centrally managed versions; individual projects choose their references. Preserve these choices unless the task calls for a change:

- **Application:** `ErrorOr` 2.1.1 for typed results; `FluentValidation` and its DependencyInjectionExtensions 12.2.0 for validation; `WolverineFx`, `WolverineFx.FluentValidation` and `WolverineFx.RuntimeCompilation` 6.66.1 for handlers, validation integration and code generation.
- **Identity:** `Microsoft.AspNetCore.Identity.EntityFrameworkCore` and `Microsoft.AspNetCore.DataProtection.EntityFrameworkCore` 11.0.1 for accounts and persisted protection keys; OpenIddict Abstractions, Core, EntityFrameworkCore and Server.AspNetCore 7.10.1 for OpenID Connect; `Microsoft.IdentityModel.JsonWebTokens`, `Protocols.OpenIdConnect` and `Tokens` 8.23.0 for protocol and token support; `Microsoft.Bcl.Cryptography` 11.0.1 for platform cryptography APIs.
- **Persistence:** `Microsoft.EntityFrameworkCore`, `.Design` and `.Relational` 11.0.1 plus `Npgsql` and `Npgsql.EntityFrameworkCore.PostgreSQL` 11.0.0 for PostgreSQL data access and migrations.
- **Runtime services:** Microsoft.Extensions DependencyInjection.Abstractions, Logging.Abstractions, Options, Options.DataAnnotations, Hosting and Http 11.0.1 for dependency injection, logging abstractions, configuration and hosted/HTTP services; `System.Threading.RateLimiting` 11.0.1 for rate limits; `MailKit` 5.0.0 for email and `libphonenumber-csharp` 9.0.45 for phone numbers; `Azure.Identity` 1.21.0 and `Azure.Security.KeyVault.Secrets` 4.7.0 for cloud authentication and secrets.
- **Observability and tooling:** OpenTelemetry Api, Exporter.OpenTelemetryProtocol, Extensions.Hosting, Instrumentation.AspNetCore and Instrumentation.Http 1.21.0 for telemetry; Serilog 4.4.1, AspNetCore 11.0.0, Enrichers.Environment 3.0.1, Sinks.Async 2.1.0 and Sinks.OpenTelemetry 4.3.0 for structured logs; Microsoft.CodeAnalysis, Scripting and Workspaces.MSBuild 5.12.0 for build-time code generation.
- **Tests:** `xunit.v3` 4.0.3, `NSubstitute` 6.2.0 and `Microsoft.AspNetCore.Mvc.Testing` 11.0.1 for tests; `Testcontainers.PostgreSql` 4.17.0 for isolated databases; `JsonSchema.Net` 9.7.1 for contracts; `BenchmarkDotNet` 0.15.8 for benchmarks; Microsoft.Testing.Extensions.CodeCoverage 18.12.0 and TrxReport 2.5.3 for reports.

## Frontend libraries

The operator console uses **Angular** and TypeScript, with **Angular CDK** and **Spartan Brain** for UI primitives, the local `@identity/ui` workspace for shared controls, and **Lucide** for icons. **NgRx Signal Store**, Angular signals and **RxJS** manage state and asynchronous work; **Transloco** provides translations. **Bun** manages the workspace. **ESLint**, **Stylelint** and **Prettier** enforce quality; **Vitest**, **jsdom** and **Playwright** support unit and browser tests. See the frontend manifests and lockfile for exact dependencies and versions.

The common Identity theme is owned by `src/frontend/shared/ui`: reuse its tokens, controls, fonts and theme service for consistent light, dark, system and palette support. The Razor account portal uses synchronized copies of shared theme and brand assets and keeps its own browser preferences. After changing those assets, run `python3 scripts/dev/sync-account-assets.py`; use `--check` to verify synchronization.

## Working rules

If `.codegraph/` exists, use CodeGraph for symbol lookup and impact analysis. Follow:

@.agents/rules/maintainability.md
@.agents/rules/review.md

Keep the quality analyzer enabled, including for tests. Keep the precompiled EF Core model enabled; regenerate it with `bash scripts/db/regenerate-compiled-model.sh` after entity, mapping, EF Core or Npgsql changes. Container builds must pre-generate Wolverine handlers and retain static loading.

Run affected builds and tests. Run `python3 scripts/quality/check-limits.py` after changing analyzer, SDK or build settings, and `bash scripts/agents/check-agent-rules.sh` after changing this file or its rules.
