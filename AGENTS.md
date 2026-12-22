# Sankrav Identity

Shared sign-in and account platform for Sankrav products. See [README.md](README.md) for local setup and use. Local `docs/` is not tracked and may be absent.

## Architecture

The .NET backend follows Domain → Application ← Infrastructure boundaries: business rules live in Domain and Application, with database and external integrations in Infrastructure. Identity Host provides OpenID Connect sign-in and the Razor customer portal. Worker handles background delivery and lifecycle processing. Admin serves the private operator API and Angular console. Publisher supports reviewed application publishing; Migrations owns database deployment. Shared Contracts, Client and ASP.NET Core libraries support product integrations. PostgreSQL stores platform state.

## NuGet packages produced by Identity

- **`Sankrav.Identity.Contracts`:** shared protocol types, versioned JSON schemas and conformance examples.
- **`Sankrav.Identity.Client`:** relying-party and product-service client for sign-in, validation, status, invitations and lifecycle messages; depends on Contracts.
- **`Sankrav.Identity.AspNetCore`:** browser and receiver endpoints and adapters for ASP.NET Core products; depends on Client and transitively on Contracts.

All three target .NET 11 and currently specify `1.1.0-preview.10` in their project files. Their package READMEs and `src/samples/IdentityConsumer` describe consumption; a project version alone does not establish feed availability. Preserve compatibility and verify the package chain when changing public APIs.

The backend uses OpenIddict and ASP.NET Core Identity for authentication, EF Core/Npgsql for persistence, WolverineFx for handlers, FluentValidation and ErrorOr for validation and results, and Serilog/OpenTelemetry for observability. Azure libraries access cloud credentials and secrets. Central third-party package versions are in `src/backend/Directory.Packages.props`.

## Frontend libraries

The operator console uses **Angular** and TypeScript, with **Angular CDK** and **Spartan Brain** for UI primitives, the local `@identity/ui` workspace for shared controls, and **Lucide** for icons. **NgRx Signal Store**, Angular signals and **RxJS** manage state and asynchronous work; **Transloco** provides translations. **Bun** manages the workspace. **ESLint**, **Stylelint** and **Prettier** enforce quality; **Vitest**, **jsdom** and **Playwright** support unit and browser tests. See the frontend manifests and lockfile for exact dependencies and versions.

The common Identity theme is owned by `src/frontend/shared/ui`: reuse its tokens, controls, fonts and theme service for consistent light, dark, system and palette support. The Razor account portal uses synchronized copies of shared theme and brand assets and keeps its own browser preferences. After changing those assets, run `python3 scripts/dev/sync-account-assets.py`; use `--check` to verify synchronization.

## Working rules

If `.codegraph/` exists, use CodeGraph for symbol lookup and impact analysis. Follow:

@.agents/rules/maintainability.md
@.agents/rules/review.md

Keep the quality analyzer enabled, including for tests. Keep the precompiled EF Core model enabled; regenerate it with `bash scripts/db/regenerate-compiled-model.sh` after entity, mapping, EF Core or Npgsql changes. Container builds must pre-generate Wolverine handlers and retain static loading.

Run affected builds and tests. Run `python3 scripts/quality/check-limits.py` after changing analyzer, SDK or build settings, and `bash scripts/agents/check-agent-rules.sh` after changing this file or its rules.
