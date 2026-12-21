# Sankrav Identity contributor guide

Sankrav Identity is the shared sign-in and account platform for Sankrav products, including Retail and Garage.
The [README](README.md) covers local startup and use. [AGENT_HANDOFF.md](AGENT_HANDOFF.md) records earlier
decisions and handoffs; verify its status and paths against the current code.

## Structure and architecture

- `src/Sankrav.Identity.slnx` contains the .NET services, shared libraries, backend tests and benchmarks.
- `src/backend/sankrav-identity/` contains the Domain, Application and Infrastructure layers, plus Host,
  Worker, Admin, Publisher and Migrations projects. Domain and Application contain business rules;
  Infrastructure implements persistence and external integrations. Host serves sign-in and the customer
  portal; Worker handles background work; Admin serves operator APIs; Publisher supports guided publishing.
- `src/backend/shared/` contains the public contracts, client and ASP.NET Core integration libraries.
  `src/backend/tests/` contains backend unit and integration tests, benchmarks and contract fixtures.
- `src/frontend/identity-admin/` contains the Angular operator console; `src/frontend/shared/ui/` contains
  its shared UI components. Frontend workspace configuration and dependencies are under `src/frontend/`.
- `src/samples/` contains a client integration sample; `scripts/` contains development, database, quality,
  operations and performance tools; `infra/` contains infrastructure and local proxy configuration.
- The root Compose files and `scripts/dev/start-publishing.sh` start the local platform. `docs/` is local-only
  and may not exist in a fresh checkout.

The backend uses .NET 11, ASP.NET Core Identity, OpenIddict, PostgreSQL, EF Core/Npgsql and Wolverine.
The operator console uses Angular, TypeScript, NgRx Signal Store and Bun. Versions are pinned in
`global.json`, `src/backend/Directory.Packages.props` and `src/frontend/bun.lock`.

## Working in the repository

If `.codegraph/` exists, use CodeGraph for symbol lookup and impact analysis before editing code.
Read the [build rules](README.md) and follow both files below for every change, including new projects and tests.

@.agents/rules/maintainability.md
@.agents/rules/review.md

Create .NET projects under `src/`, with backend tests under `src/backend/tests/`. Inherit the root EditorConfig and the MSBuild files under `src/backend/`.
Keep the quality analyzer in the build, including for test projects. Never split a class into partial files
to evade the class limit.
Always keep the precompiled EF Core model (`Persistence/Generated/CompiledModel/IdentityDbContextModel.Instance`)
enabled on runtime `IdentityDbContext` registrations — never remove `.UseModel(...)` or revert to runtime model
building. Regenerate it via `bash scripts/db/regenerate-compiled-model.sh` after any entity, mapping, EF Core or
Npgsql change. Keep Wolverine handlers pre-generated at image build time (`codegen write` + `TypeLoadMode.Static`)
so Roslyn never loads inside the 256 MiB / 128 MiB runtime containers.
Run the affected builds and tests before finishing.
Run `python3 scripts/quality/check-limits.py` after changing analyzers, the SDK or build settings.
Run `bash scripts/agents/check-agent-rules.sh` after editing this guide or its rules.
