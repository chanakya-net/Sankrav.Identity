# Maintainability Rules

These rules apply to every code change. Keep this file under 12,000 characters (`scripts/agents/check-agent-rules.sh`).

## 1. Shape of the code

- Limit handwritten C# files to 500 lines and each class to 500 lines across all handwritten partial declarations.
- Keep methods, constructors, accessors and local functions within 80 lines, six parameters and four levels of control-flow nesting.

- **One statement per line**, and keep lines at 140 characters or fewer. When wrapping calls or declarations, put one argument or parameter per line; break long conditions before `&&` / `||` and method chains before `.Method(`.
- Keep methods, classes and source files focused on a single responsibility, using early returns and named steps (`ValidateInput`, not `DoStep2` or `Helper`) instead of deep nesting. If a rule cannot be met cleanly without harming clarity, explain why in the PR description.

## 2. Dependencies and collaborators (backend)

- Extract a cohesive collaborator class (`public sealed`, stateless, registered with the consumer's lifetime) only when it owns a distinct sub-responsibility and removes dependencies from its consumer.
- **No pass-through wrappers** or single-caller procedural wrapper chains.
- **No facade over locks.** Lock acquisitions stay in the operation's top-level method, in lock order, so the full lock order reads in one place. Any helper that acquires a lock states it in its name (`LockAccountAndReserveAsync`).
- **Transactions, saves and their `try`/`catch`/`finally` stay in the top-level method.** A collaborator never begins, commits, rolls back or saves.
- Never use framework-discovered names (`*Handler`, `*Consumer`, `Handle`, `Consume`) on classes or methods not meant for framework discovery.
- Leave look-alike classes separate whenever their write order, checks, error codes, rounding or lock placement differ. Avoid boolean-flag behaviour switches and speculative interfaces.

## 3. Errors

- **Every error code is defined once**, in its project's `Common/Errors/` partial `Errors` catalogue (`Errors.Group.Name` for code `Group.Name`). Never write inline `Error.Validation(...)` literals outside the catalogue, and never return an existing code with a different kind or message.

## 4. Database

- **No business logic in the database.** Business rules, state transitions, retry/lease policy, authorisation, locks and writes live in application code, return catalogue errors, and run in the operation's transaction under its locks. Prefer schema constraints (`CHECK`, `UNIQUE`, `FOREIGN KEY`, `EXCLUDE`), indexes, RLS policies and grants whenever a constraint expresses the rule.
- A **trigger** may only refuse `UPDATE`, `DELETE` or `TRUNCATE` of immutable recorded data. It may not validate against other rows/tables, enforce a state machine, authorise callers, mutate rows, take locks, or read session settings, the clock or the current user.
- A **SQL function** may only read: either a privileged entry point that checks its caller and runs a scoped read, or an RLS policy helper. It may not insert, update, delete, lock rows, or leave session settings altered.
- **Every database change must also work with the version that runs when it is released,** because a rollback leaves the database as it is. Remove a column or table only when the version that runs no longer uses it.

## 5. Layering and concurrency

- Recognise persistence failures through inner-layer abstractions, never by catching ORM/driver exceptions in inner layers. Keep `catch` clauses in their original order and put the abstraction check first in filters: `when (unitOfWork.IsWriteFailure(ex) && …)`.
- **Read the clock once per operation** and pass the instant down (two reads can cross midnight).
- **Decide once, under the lock.** Any unlocked pre-check is an optimization only; re-evaluate authoritatively after acquiring the lock.

## 6. Tests and commits

- Construct the system under test through a single helper per test class (`CreateSut()` / `setup()`), share realistic fake helpers instead of duplicating setup, and name tests/fixtures for behaviour rather than ticket, phase or slice codes.
- Keep pure refactors separate from behaviour changes when practical. A behaviour-preserving refactor never alters test assertions, arranged data, lock/await/write order, transaction/`try` scope, cancellation tokens, query evaluation timing, or decimal rounding order.
- Run the build and affected unit and integration tests before finishing; changes to shared locking, transactions, DI registration or persistence infrastructure require the relevant integration suite.

## 7. Identity web applications

- Keep feature code in its feature directory, shared API and session logic in core, and reusable controls, themes and tokens
  in src/frontend/shared/ui. This source is owned by Identity. Never depend on another product checkout.
- Use OnPush and separate HTML templates for every Angular component. Use stable list identities, computed presentation state,
  Angular signals for local state and NgRx Signal Store for server-backed feature state. No HTTP or unmanaged subscriptions in views.
  Load features lazily. Use Transloco for user-facing text and local semantic theme tokens for colors.
- Handwritten frontend sources are limited to 500 lines, 140 columns except URLs, 80 lines per function, 20 functions per TypeScript file,
  6 parameters, 4 levels of nesting, complexity 15 and one statement per line. Use two spaces and external HTML.
- Run bun install --frozen-lockfile --ignore-scripts, bun run lint, bun run test and bun run build from the Identity repository.
  Preserve keyboard focus, appearance before first paint, masked data, least privilege and CSRF checks.
