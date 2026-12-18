# Anti-Accretion and Risk Review Rules

Keep this file under 12,000 characters (`scripts/agents/check-agent-rules.sh`).

- **Verify against code, not prose.** Treat docs and comments as hints; verify upstream guarantees, schemas, lock orders and RLS policies directly in source code before adding or removing checks.
- **Prefer direct domain flow over plumbing.** Avoid intra-layer `TypeA -> TypeB -> TypeA` round-trips, string serialization/re-parsing of structured data, and speculative config flags or mini rule engines. In C#, prefer sequential `async` steps with early returns over LINQ chains that obscure error checks, lock order or decimal rounding.
- **No production shims for synthetic tests.** Never widen a production signature or add fallback branches solely for unit-test fixtures; update the test fixture instead (removing an existing production shim is a behaviour change and belongs in its own commit).
- **High-risk diff check.** On changes touching concurrency, locks, transactions, RLS, credentials, sessions or token issuance, inspect `git diff` specifically for lock-order cycles, leaked connection/RLS session state, replay and idempotency regressions, and cross-client data access, and state any `Residual risk` or `Could not verify` items plainly to the user.
