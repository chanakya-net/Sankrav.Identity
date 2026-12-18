#!/usr/bin/env bash
# Checks the agent guide and rule files that AI tools load on their own:
# - AGENTS.md and every .agents/rules/*.md stay within the 12,000-character
#   rule-file limit, so no tool truncates them;
# - CLAUDE.md and GEMINI.md are symlinks to AGENTS.md;
# - AGENTS.md imports every rule file (`@.agents/rules/<file>.md`), and every
#   import points at a file that exists.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

python3 - <<'PY'
import os
import re
import sys
from pathlib import Path

LIMIT = 12_000
failures = []

guide = Path("AGENTS.md")
rule_files = sorted(Path(".agents/rules").glob("*.md"))

for path in [guide, *rule_files]:
    length = len(path.read_text(encoding="utf-8"))
    if length > LIMIT:
        failures.append(f"{path}: {length} characters, over the {LIMIT} limit")

for alias in ("CLAUDE.md", "GEMINI.md"):
    if not Path(alias).is_symlink() or os.readlink(alias) != "AGENTS.md":
        failures.append(f"{alias}: must be a symlink to AGENTS.md")

imports = set(re.findall(r"^@(\S+)\s*$", guide.read_text(encoding="utf-8"), re.MULTILINE))
for target in sorted(imports):
    if not Path(target).is_file():
        failures.append(f"AGENTS.md: import @{target} points at a missing file")
for path in rule_files:
    if str(path) not in imports:
        failures.append(f"AGENTS.md: missing import line @{path}")

if failures:
    print("\n".join(failures), file=sys.stderr)
    sys.exit(1)

print(f"Agent rule files OK: {', '.join(str(p) for p in [guide, *rule_files])}")
PY
