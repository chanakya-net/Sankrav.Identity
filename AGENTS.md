# Sankrav Identity

Shared sign-in and account platform for Sankrav products. See [README.md](README.md) for local setup and use.

- `src/backend/sankrav-identity/`: .NET Domain, Application and Infrastructure layers; Host, Worker, Admin, Publisher and Migrations services.
- `src/backend/shared/`: integration libraries and contracts. `src/backend/tests/`: tests, benchmarks and contract fixtures.
- `src/frontend/`: Angular operator console, shared UI and Bun workspace. `src/samples/`: integration sample.
- `scripts/` and `infra/`: development, operations and infrastructure. `docs/` is local-only.

The stack uses .NET, ASP.NET Core Identity, OpenIddict, PostgreSQL, EF Core/Npgsql, Wolverine and Angular. The solution is `src/Sankrav.Identity.slnx`.

If `.codegraph/` exists, use CodeGraph for symbol lookup and impact analysis. Follow these project rules:

@.agents/rules/maintainability.md
@.agents/rules/review.md

Keep the quality analyzer enabled, including for tests. Keep the precompiled EF Core model enabled and regenerate it with `bash scripts/db/regenerate-compiled-model.sh` after entity, mapping, EF Core or Npgsql changes. Container builds must pre-generate Wolverine handlers and retain static loading.

Run affected builds and tests. Run `python3 scripts/quality/check-limits.py` after changing analyzer, SDK or build settings, and `bash scripts/agents/check-agent-rules.sh` after changing this file or its rules.
