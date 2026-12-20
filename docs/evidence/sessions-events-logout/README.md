# Sessions, status, events and logout local evidence

20 December 2026 · Phase 1 Stage 6 · Local implementation on `feat/phase-1-stage-6-sessions-status-events-logout` (branched from `main` `347a000`). Stage exit remains open pending independent security review, live Retail/Garage consumer integration, live Azure test deployment/8-hour soak, and hosted CI.

## 1. Architecture, Protocol & Invariants Summary

- **Schema & database invariants** (`Sankrav.Identity.Migrations/Stage6Schema.cs`, migration `20261219192243_Stage6SessionsEventsLogout`):
  - `identity_provider_sessions` + `immutable_revoked_provider_session` trigger (forbids un-revoking a session or extending `absolute_expires_at_utc` after creation).
  - `identity_session_client_bindings` extended with `product` and `logout_delivery_needed`, indexed by `ix_identity_session_client_bindings_product_sid` and `ix_identity_session_client_bindings_subject_product`.
  - `identity_product_links` + `immutable_product_link_protection` trigger (monotonic `protected_history` — once true, cannot be cleared by product signals or runtime SQL).
  - `identity_signal_receipts` (`PRIMARY KEY (product, signal_id)`) enforcing caller-scoped idempotency and conflicting-payload rejection.
  - `identity_product_stream_counters` + `identity_event_outbox` (`ux_identity_event_outbox_product_position`) ensuring strictly gap-free per-product stream positions, partial `ix_identity_event_outbox_pending_claim`, and partial `ix_identity_event_outbox_delivered_cleanup`.
  - `identity_session_tombstones` (`retain_until_utc >= 37 days`) with `ix_identity_session_tombstones_retain_until`.
  - `identity_event_key_references` (dedicated RS256 event/logout signing key set published at `GET /.well-known/event-jwks`, separate from OIDC ID-token keys, with `immutable_denied_event_key` trigger and Base64 PKCS#8 DER secret storage so `worker-secrets.json` remains free of OIDC key material).
  - `identity_delivery_controls` (per-product `product_events` and per-client `client_logout` operational pause switches).
- **Single revision & security-stamp writer**: `CredentialWriter.cs` remains the sole writer of `security_revision` and `SecurityStamp` across the entire repository (enforced by `AccountArchitectureTests`), unifying `SignOutEverywhere`, `DisableAccount`, `EnableAccount`, and `CloseAccount` in atomic single-statement CTEs that also write tombstones, advance per-product stream counters, insert outbox rows, and call `pg_notify('identity_event_outbox_ready', '1')`.
- **Product APIs (`/api/v1/*`, `ProductService` auth scheme)**:
  - Caller product derived solely from constant-time comparison against cached service credentials (`identity--status-query--<product>` or `identity--product-signal--<product>`); zero DB calls for auth; caller-supplied product headers ignored.
  - `POST /api/v1/status`: 1 read-only DB trip, 0 writes, batch limit `Profile.StatusLimit` (200), strictly uniform `{"active":false}` for every inactive reason (revoked, expired, disabled, closed, revision mismatch, unlinked, cross-product, unknown), protected by `"status-api"` concurrency limiter shedding with `503 Service Unavailable`, `Retry-After: 1`, and `Problem { code: "unavailable" }`.
  - `POST /api/v1/signals`: 1 DB trip supporting all 4 Stage 1 signals (`LinkEstablished`, `ProtectedBusinessHistoryEstablished`, `ApplicationDisconnect`, `ReviewStatus`) with caller binding/authorization verification before `LinkEstablished`, idempotent receipt replay, and `409 Conflict` on mismatched duplicate `id`.
  - `GET /api/v1/snapshot`: 1 keyset-paginated DB trip (`limit <= 500`), repairing any active orphan tombstones bound to the calling product into real, persisted, unique `stream_position` rows on `identity_product_stream_counters` + `identity_event_outbox` (and persisting pre-settled `origin_excluded` cursor rows on originating-product logouts so cursors never collide with future events), streamed via `Utf8JsonWriter` directly to `IBufferWriter<byte>`.
  - `POST /api/v1/sessions/terminate`: 1 caller-scoped DB trip acquiring canonical `AspNetUsers FOR UPDATE` lock order (with `40P01` deadlock retry), revoking the session, writing its tombstone, and emitting `SessionRevoked` (with exact bound `logout_client_ids` where `logout_delivery_needed = true`) only to non-originating bound products.
- **Event & Back-Channel Logout Delivery Worker (`LifecycleEventDeliveryProcessor` + `EventDeliveryWorkerService`)**:
  - Dedicated `LISTEN identity_event_outbox_ready` wake-up connection with 5-second idle fallback poll and independent non-blocking per-product dispatch (`StartBackgroundBatchAsync`) so a slow product never stalls other products.
  - Exact 2-trip DB cycle: Trip 1 `FOR UPDATE SKIP LOCKED` priority-first claim (`priority ASC, stream_position ASC`, revocations priority 1 ahead of profile priority 10) honoring `identity_delivery_controls` and per-product concurrency bounds (`MaxInFlightPerProduct = 3`: 2 standard slots — with logout retries capped at 1 slot so ordinary events keep a slot — plus 1 reserved fresh priority-1 revocation slot); all HTTP dispatch runs outside any DB transaction; Trip 2 single set-based `UNNEST` result update.
  - Signs `sankrav-events+jwt` envelopes (batches up to 100 events) and OIDC Back-Channel Logout `logout+jwt` tokens using reference-counted `EventSigningLease` handles (so signing-key cache swaps never dispose an RSA key in use by an in-flight delivery). Tracks event and logout delivery separately (`event_delivered_at_utc`, `'logout_paused'` status) so pausing `client_logout` never re-posts acknowledged events or triggers false lag alerts, and resuming immediately schedules paused rows for logout-only delivery.
  - Never quarantines transient errors (`5xx`, `429`, transport/timeout, missing issuer/key/credential) — retries indefinitely at capped exponential backoff with jitter and escalates after `FailureEscalationThreshold` (5 consecutive failures, `identity.events.escalations` + structured warning). On HTTP `400`, uses binary-halving bisection (`EventBatchBisector`) with incremental progress saving and lease renewal, and keeps revocations retryable (`http_400_all_failed`) if every event in a batch fails 400. `CheckLagAndAlertAsync` reports both undelivered lag and quarantined rows, and operator replay resets `attempts = 0` and `event_delivered_at_utc = NULL`.
  - Browser `/connect/logout` validates registered `post_logout_redirect_uri`, derives `LogoutOriginProduct` only from cryptographically verified `id_token_hint` (`aud`) or unambiguous registered `post_logout_redirect_uri` (never untrusted `client_id`), revokes the provider session, excludes the originating product from echo delivery while persisting its real stream position, and fails closed with `503` if the session revocation write fails.
  - Host `SessionExpirySweeperService` drains due expired sessions in a loop until caught up (locking `AspNetUsers` in canonical `FOR UPDATE SKIP LOCKED` order with `40P01` deadlock retry and structured failure logging), writing tombstones and emitting `SessionRevoked` + session-scoped `logout+jwt`.
  - Azure OpenTofu (`infra/tofu/main.tf`, `variables.tf`, `monitoring.tf`) configures Worker `IdentityPlatform__IssuerUri`, default event signing key & delivery credentials, dedicated Worker-only `product_egress_cidrs` HTTPS NSG rules, and `event_delivery_degraded` lag/quarantine alert rule; `Sankrav.Identity.Migrations` provides full CLI parity for event keys, delivery controls, and account lifecycle operations when `ExposeInternalEndpoints=false` (documented in [docs/runbook.md](../../runbook.md)).

## 2. Query Budgets (Spec §13.4 / PM1)

All Stage 6 budgets are defined in [docs/query-budgets.md](../../query-budgets.md) and enforced by `QueryBudgets` and `CommandMonitor` in `Stage6QueryBudgetAndPlanTests` (verified across batch sizes 1/10/50, session counts 1/10/100, and worker batch sizes 1/10/20 across multiple products).

| Operation | Budget (DB trips) | Measured | Notes |
|---|---:|---:|---|
| `GET /.well-known/event-jwks` | 0 | 0 | Cached pre-serialized public event JWKS |
| `POST /api/v1/status` (1, 10, 50 items) | 1 (0 writes) | 1 | Single `UNNEST` read; 0 auth DB trips |
| `POST /api/v1/signals` (new / replay) | 1 | 1 | Single idempotent CTE |
| `POST /api/v1/sessions/terminate` | 1 | 1 | Caller-scoped revoke + tombstone + outbox |
| `SignOutSessionAsync` (here / device) | 1 | 1 | Revoke + tombstone + outbox + `pg_notify` |
| `SignOutEverywhereAsync` (1, 10, 100 sessions) | 1 | 1 | Single `CredentialWriter` locked CTE |
| `GET /api/v1/snapshot` (keyset page) | 1 | 1 | Streamed directly via `Utf8JsonWriter` |
| Worker delivery cycle (`ProcessBatchAsync`) | 2 | 2 | 1 `SKIP LOCKED` claim + 1 `UNNEST` update |
| `ReplayAsync` (range requeue) | 1 | 1 | Index range update + audit + `pg_notify` |
| `CleanupExpiredAsync` (`<= 500` chunk) | 1 | 1 | `ctid = ANY(ARRAY(...))` chunked delete |

## 3. Execution Plans (Spec §13.4 / PM2 / PM3)

Captured via `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)` in `Stage6QueryBudgetAndPlanTests` against volume-seeded tables (2,000 users, 2,000 links, 2,000 sessions/bindings, 30,000 outbox rows, 2,000 tombstones). **Zero sequential scans** on any growing table across all 10 archived plans.

| Query | Archived Plan | Execution Time | Primary Index Paths |
|---|---|---:|---|
| Batch Status check | [stage6-status-batch.json](plans/stage6-status-batch.json) | 0.158 ms | `ix_identity_session_client_bindings_product_sid`, `identity_provider_sessions_pkey`, `PK_AspNetUsers`, `identity_product_links_pkey` |
| Reconciliation Snapshot page | [stage6-snapshot-page.json](plans/stage6-snapshot-page.json) | 0.577 ms | `ux_identity_event_outbox_product_position`, `ix_identity_session_tombstones_retain_until`, `ix_identity_event_outbox_product_logout_sid`, `ix_identity_session_client_bindings_product_sid`, `PK_AspNetUsers` |
| Session expiry sweep chunk | [stage6-session-expiry-sweep.json](plans/stage6-session-expiry-sweep.json) | 0.108 ms | `ix_identity_provider_sessions_active_expiry`, `Tid Scan`, `PK_identity_session_client_bindings` |
| Product Signal receipt & protection | [stage6-signal-protect.json](plans/stage6-signal-protect.json) | 0.468 ms | `identity_signal_receipts_pkey`, `identity_product_links_pkey`, `PK_AspNetUsers` |
| Backend Session Termination | [stage6-backend-terminate.json](plans/stage6-backend-terminate.json) | 0.355 ms | `PK_AspNetUsers`, `ix_identity_session_client_bindings_product_sid`, `ix_identity_session_client_bindings_subject_product`, `ix_identity_provider_sessions_actor_active` |
| Sign Out Here | [stage6-signout-here.json](plans/stage6-signout-here.json) | 0.344 ms | `PK_AspNetUsers`, `identity_provider_sessions_pkey`, `ix_identity_session_client_bindings_subject_product` |
| Outbox Range Replay | [stage6-replay.json](plans/stage6-replay.json) | 0.746 ms | `ux_identity_event_outbox_product_position` |
| Worker Claim (`SKIP LOCKED`) | [stage6-worker-claim.json](plans/stage6-worker-claim.json) | 0.339 ms | `ix_identity_event_outbox_pending_claim` (partial index), `identity_delivery_controls_pkey`, `PK_identity_feature_switches` |
| Worker Set-Based Result Update | [stage6-worker-record-results.json](plans/stage6-worker-record-results.json) | 0.026 ms | `identity_event_outbox_pkey` |
| Outbox & Tombstone Chunk Cleanup | [stage6-cleanup-chunk.json](plans/stage6-cleanup-chunk.json) | 0.572 ms | `ix_identity_session_tombstones_retain_until`, `ix_identity_event_outbox_delivered_cleanup`, `Tid Scan` |

## 4. Latency, Throughput, Allocation, Delivery Bound & Container Memory (Spec §13.4 / PM10–PM14)

### Allocation Benchmark Gate (`Sankrav.Identity.Benchmarks`, Release)
`EventEnvelopeSigner` uses `ArrayBufferWriter<byte>` + `Utf8JsonWriter` + `System.Buffers.Text.Base64Url` over pooled `ArrayPool<byte>.Shared` buffers and `RSA.TrySignData`, reducing 100-event batch signing allocations by 71% (`310,583 B/op -> 89,310 B/op`).

| Benchmark | Measured Bytes/op | Latency/op | Gate Limit | Result |
|---|---:|---:|---:|---|
| `Stage6StatusBatch10Json` | 5,472 B/op | 7.27 µs | 8,192 B/op | PASS |
| `Stage6EventEnvelopeSign1` | 3,280 B/op | 730.37 µs | 6,144 B/op | PASS |
| `Stage6EventEnvelopeSign100` | 89,310 B/op | 747.94 µs | 131,072 B/op | PASS |
| `Stage6LogoutTokenSign` | 2,928 B/op | 728.26 µs | 6,144 B/op | PASS |

### Live Docker Compose HTTPS Status Load & Sizing Model (`scripts/perf/stage6-load-soak.py`)
Measured against the live isolated Compose stack (`https://accounts.sankrav.test:8443` via Caddy TLS -> `identity-host` `mem_limit: 256m` -> PostgreSQL 17):

| Workload | Concurrency | Requests | Throughput | Bindings/sec | p50 | p95 (budget `< 20 ms`) | p99 (budget `< 50 ms`) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Status batch 1 | 10 | 200 | 4,095.0 req/s | 4,095 /s | 1.57 ms | 8.27 ms | 9.81 ms |
| Status batch 10 | 16 | 400 | 5,179.0 req/s | 51,789 /s | 2.35 ms | 4.58 ms | 11.62 ms |
| Status batch 50 | 10 | 200 | 4,171.4 req/s | 208,572 /s | 1.95 ms | 3.45 ms | 4.34 ms |

- **Sizing model**: With 5-minute product status cache TTL, 100,000 concurrent active product sessions produce ~333 status checks/sec (`100,000 / 300 s`). At the measured single-instance rate of **4,095–5,179 req/s** (`51,789–208,572 bindings/sec` batched), a single 256 MiB Host replica retains >12× headroom for single-item checks and >150× headroom for batched checks.
- **Revocation delivery bound (PM12)**: Verified by `Stage6SessionsEventsLogoutIntegrationTests.FaultInjection_IsolatesProducts_RenewsRetryEnvelope_PrioritizesRevocations_QuarantinesAndAlerts` (priority-1 revocations delivered ahead of profile backlog in the first claim batch, isolated per product) and `Stage6QueryBudgetAndPlanTests` (concurrent `SignOutEverywhere` + delivery + cleanup well under the 30-second revocation delivery bound).

### Container Memory & Isolation (`scripts/perf/check-container-limits.sh` + `docker stats`)
- `identity-host` (`mem_limit: 256m`): **`118.7 MiB -> 146.8 MiB / 256 MiB`** (57.3%, `109.2 MiB` headroom).
- `identity-worker` (`mem_limit: 128m`): **`104.5 MiB -> 104.4 MiB / 128 MiB`** (81.6%, completely flat across load).
- Streaming multi-page Snapshot & blocked-product worker isolation (`Stage6EdgeCasesAndBrowserLogoutTests`): verified ordered gap-free pagination and bounded managed heap delta (`< 32 MiB`) under 300 failing rows in an isolated product.

## 5. Security, Least Privilege & Key-Compromise Verification

- **Database role least privilege** (`DatabaseRolesAndGrantsTests.Stage6Tables_EnforceLeastPrivilegeAcrossHostWorkerAndReadOnlyRoles`):
  - `identity_host_runtime`: denied `DELETE` on `identity_event_outbox`, `identity_session_tombstones`, `identity_signal_receipts`, and `identity_event_key_references`.
  - `identity_worker_runtime`: denied `SELECT` on `identity_key_references`, `AspNetUsers`, `account_factor`, `account_recovery_code`, `identity_provider_sessions`, `identity_product_links`, `identity_signal_receipts`, `identity_product_stream_counters`; denied `UPDATE` on `identity_session_tombstones`, `identity_delivery_controls`, and `identity_event_key_references`.
  - `identity_readonly_ops`: denied writes on all Stage 6 tables.
- **Worker secret isolation**: `worker-secrets.json` stores only `identity--event-key--<kid>` (Base64 PKCS#8 DER) and outbound delivery credentials — never OIDC `signing-key`, `dp-master-key`, or PEM `"PRIVATE KEY"` blocks.
- **Event signing key rotation & compromise drill** (`Stage6LifecycleAndKeyDrillTests.EventSigningKeyRotationAndCompromiseDenial_DropsDeniedKeyAndRedeliversUnderReplacement`): registers next key, denies compromised key, immediately removes denied `kid` from `/.well-known/event-jwks`, enforces DB trigger immutability on denied key, and signs subsequent deliveries under the replacement key.
- **Log redaction** (`EventsSigningAndRedactionTests`): verified no product service bearer tokens, event JWS strings, logout tokens, or raw emails leak into logs.

## 6. Remaining External Exit Gates

- Independent security review of Stage 6 auth/revocation/key-isolation boundaries.
- Live integration against real `Sankrav.Retail` and `Sankrav.Garage` event/logout consumers (Phases 2–4).
- Deployed Azure test environment verification and 8-hour sustained soak.
- Hosted GitHub Actions CI run on PR.
