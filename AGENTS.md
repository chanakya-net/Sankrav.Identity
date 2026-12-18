# Sankrav Identity contributor guide

Start with [AGENT_HANDOFF.md](AGENT_HANDOFF.md) for the workspace map, decisions and next step.
If `.codegraph/` exists, use CodeGraph for symbol lookup and impact analysis before editing code.
Read the [build rules](README.md) and follow both files below for every change, including new projects and tests.

@.agents/rules/maintainability.md
@.agents/rules/review.md

Create .NET projects under `src/` or `tests/`. Inherit the root EditorConfig and MSBuild files.
Keep the quality analyzer in the build, including for test projects. Never split a class into partial files
to evade the class limit. Run the affected builds and tests before finishing.
Run `python3 scripts/quality/check-limits.py` after changing analyzers, the SDK or build settings.
Run `bash scripts/agents/check-agent-rules.sh` after editing this guide or its rules.
