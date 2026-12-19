# Phase 1 Stage 3 account core

Base commit `899ce40` includes PR #1. Both main workflows passed on 19 December 2026. The Stage 1 lab is disposable. Its password experiment measured two commands only for success. The merged platform supplies a compiled Identity store, secret custody, migrations, runtime roles, telemetry, Mailpit and the SMS simulator. The internal test sink persists plaintext and is unsuitable for account proofs.

## Scope and sequence

1. Extend the existing Identity user and migrate contact, collision, challenge, limit, delivery and append-only evidence storage. Check migration readiness and grants with independent runtime roles.
2. Implement normalization, bounded password hashing, local breach screening and distributed limits. Configure local simulation for 100 SMS per UTC day, 60 requests per network per minute and 300 per client per minute. Require an explicit production hash dataset. Keep live SMS off.
3. Add enrollment, verification, password sign-in and phone OTP. Serialize proof consumption and check status and revision at write time. Keep hashing outside database connections. Use a dedicated encrypted queue with a separate delivery key.
4. Add recent-proof contact and credential changes, reset and protected recovery checks. Couple stamp and revision changes, domain events, notification and audit. Keep new contact ownership pending until verification.
5. Wire owned Razor Pages, validate with PostgreSQL, mail and SMS simulation, then measure query counts, plans, latency, throughput, allocations and sustained memory. Document remaining gates and update the handoff.

## Boundaries and evidence

The baseline is the Desktop Phase 1 spec plan and Stage 3 HLD, sequences and implementation plan, the matching workspace copy, specification sections 3, 8–14 and the Stage 1 gap, threat and performance records. Acceptance covers A01, A04, A06 and the credential portion of A12. Stage 4 owns OIDC, Stage 5 full portal and MFA, Stage 6 durable sessions and product propagation, Stage 7 reviewed recovery. No product changes or cloud operations are part of this branch.

Keep the owner reviews, deployed Azure tests, device trust, long soak and operator walkthrough separate from local evidence. A local build cannot close these gates.
