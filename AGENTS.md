# Sankrav Identity

Use the [setup and recovery guide](README.md). Local `docs/` may be absent.
Use CodeGraph for lookup and impact analysis when `.codegraph/` exists.

@.agents/rules/maintainability.md
@.agents/rules/review.md

- Preserve SDK compatibility. Verify the full package chain with the independent consumer after public API changes.
- Identity owns the shared UI. After brand or theme changes run `python3 scripts/dev/sync-account-assets.py`, then verify with `--check`.
- Keep the analyzer enabled in tests and production. Regenerate the compiled EF model after entity, mapping, EF Core or Npgsql changes with `bash scripts/db/regenerate-compiled-model.sh`. Keep precompiled models and static loading of pregenerated Wolverine handlers in containers.
- Run affected builds and tests. After analyzer, SDK or build changes run `python3 scripts/quality/check-limits.py`. After instruction changes run `bash scripts/agents/check-agent-rules.sh`.
