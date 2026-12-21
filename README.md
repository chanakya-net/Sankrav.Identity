# Sankrav.Identity

Shared identity and sign-in service for Sankrav Retail and Sankrav Garage.
Start with the [agent handoff](AGENT_HANDOFF.md) for the local workspace and implementation status.

Start new installations with [guided publishing](docs/publishing.md). Registration and activation run through the private console.

See the [platform completion runbook](docs/platform-completion-runbook.md) for the new operator roles,
managed registrations, recovery approval, case notices, passkeys, checkpoint verification and rollout gates.

## Operator console and account portal

Use the [local operator guide](docs/identity-admin.md) for Angular setup, MFA, features and access boundaries.
The operator console has its own ASP.NET Core host. Customer account management remains in Razor Pages.
Run web checks from the repository root with Bun. Run the existing backend checks independently.

## Build rules

Create projects under `src/` and `tests/`. Use the SDK in [global.json](global.json).
[Directory.Build.props](Directory.Build.props) enables code style checks and warnings as errors.
[Directory.Build.targets](Directory.Build.targets) compiles the [Roslyn analyzer](scripts/quality/SourceSizeAnalyzer.cs)
with the SDK during a normal C# build. The analyzer stays in intermediate output. No global tool install is needed.

The [root EditorConfig](.editorconfig) makes all six diagnostics errors for handwritten C#, including tests.

| Diagnostic | Inclusive limit |
| --- | --- |
| IB1001 | 140 characters per line, excluding lines containing `://` |
| IB1002 | 500 physical lines per file, including comments and blank lines |
| IB1003 | 80 lines per method, constructor, operator, accessor or local function |
| IB1004 | 6 parameters per checked member |
| IB1005 | 4 nested control-flow levels per checked member |
| IB1006 | 500 lines per class or record class, summed across handwritten partial declarations in a compilation |

The first five checks come from IntelliBill (Sankrav.Retail, revision `dcf1cbec5`).
Identity adds IB1006. Declaration spans include attributes, braces and internal comments.
A trailing newline adds no extra file line. Generated code and paired EF scaffolds are excluded.
Handwritten migrations remain in scope. Preserve the root configuration when adding nested project settings.
The frontend and Android EditorConfig files provide editor defaults only. C# checks run on build.

## Verify the rules

Run these commands from the repository root with Python 3, Bash and the pinned SDK.

```sh
bash scripts/agents/check-agent-rules.sh
python3 scripts/quality/check-limits.py
```

The second command builds temporary fixtures, verifies exact diagnostics from deliberate violations
and removes the fixtures. Once service projects exist, also build and test those projects.

## Runtime performance invariants

- **Precompiled EF Core model:** Runtime `IdentityDbContext` registrations must use the precompiled model
  (`Persistence/Generated/CompiledModel/IdentityDbContextModel.Instance`). After any entity, configuration,
  EF Core or Npgsql change, regenerate it with `bash scripts/db/regenerate-compiled-model.sh`.
- **Pre-generated Wolverine handlers:** Container builds run `codegen write` and run in `TypeLoadMode.Static`
  so Roslyn is never loaded at runtime inside the 256 MiB Host / 128 MiB Worker container limits.
- **Test coverage gate:** Maintain >= 90% line coverage across every production assembly
  (`python3 scripts/quality/check-coverage.py --min-total 90 --min-assembly 90`).
