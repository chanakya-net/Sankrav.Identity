# Sankrav Identity provider profile v1

Version 1 provider contracts with negotiated version 2 extensions, packaged for .NET 11. The NuGet package exposes typed messages and ContractJson, a System.Text.Json source-generated context. The v1 directory contains JSON Schema 2020-12, examples, named defaults, and both valid and deliberately over-limit samples. JSON numbers for instants are Unix seconds in UTC. Names, issuer URLs, subjects and identifiers use ordinal case-sensitive comparison. Do not trim, case-fold or match a subject by contact.

## Compatibility

| Consumer | Target | Evidence |
|---|---|---|
| Standalone reference validator | 1.0 | Tested locally, see conformance report |
| Real Identity Host and Worker | v1, negotiated v2 | Local PostgreSQL integration tests validate the provider; typed acknowledgement passes the real Worker parser |
| Sankrav.Identity.Client | v1 and negotiated application receipts | Local integration test exercises real Host MFA, exact callback issuer, confidential redemption, status and admission hold; SDK tests exercise signed messages and receipts |
| Retail adapter | 1.0 | Pending phase 2 |
| Garage adapter | 1.0 | Pending phase 3 |
| Retail Android and Apple | 1.0 via Retail adapter | Pending phase 2 |
| Garage Android | Same confidential Garage server as web | No native registration |

The WhatsApp Messaging integration targets the prerelease 1.1 package line on .NET 11. The .NET 10 target is unsupported. Local actual-Host evidence is in PackagedClientInteroperabilityTests, and Worker acknowledgement compatibility is in EventAcknowledgementContractTests. Hosted activation, actual installed package deployment and production TLS/key rotation rehearsals remain release gates.

Each schema declares x-version and the v1 URL. Version the transport path and event payload independently. After sign-off only additive compatible changes are allowed within v1. Deploy readers before writers, negotiate optional additions when readers are strict, and test all rows. New required fields, altered semantics, or incompatible values require a new version and matrix entry. Never infer support from compilation.

## Trust and clients

Use exact pinned issuer and metadata addresses per environment. Only the loopback fixture runner accepts HTTP. Never register test keys or origins in deployed configuration. For each product, platform and environment register a distinct client with exact HTTPS redirect and logout addresses. Use no wildcards. A public native client has no secret, a confidential web API authenticates at exchange. Public registration is disabled. Require authorization code and S256 PKCE, match one-use state and nonce, the initiating tab or installation, original client, redirect and verifier. Exchange only at the product backend. Discard results on failed validation or ambiguous redemption. No implicit, password or reusable provider refresh grants.

The JWS protected header carries alg RS256, typ and kid. Reject untrusted algorithms, mismatched token purposes or issuer, stale timestamps, invalid signatures, unregistered audiences or bad nonce. This v1 profile uses a single audience. Reject denied keys even from caches. Keep one discovery document and bounded verification keys per configured issuer and purpose, at most 300 seconds; refresh unknown keys, respect provider cache age and apply configured key denial before cached trust. Coalesce misses and allow at most one unknown-key refresh per rotation step with a cooldown. Never use key URLs from a token. The lab simulates two explicit steps.

The identity schema describes the normalized result after OIDC library validation. Include sub, sid, iat, exp, auth_time, amr, nonce and security_revision. A web and native client of the same product see the same sub and separate sid for distinct sessions. Request name with profile, email and email_verified with email, phone_number and phone_number_verified with phone. Missing verification means unverified. Never issue tenant, role, membership, subscription, licence or admin. Consumers discard all such input before projection. No identity result authorizes a business action.

## Status and reconciliation

Use separate authenticated service credentials per product and purpose over TLS. Derive product from the credential. Do not take a product identity from the body. Reject unknown clients before doing work. Refuse bodies beyond configured size and cardinality before allocating an entire batch.

- POST /api/v1/status takes a list of 1 to 200 subject and provider-session pairs. A single check uses one element. Reply in request order with exactly one entry per pair. Active returns revision, expiry and contact version. Revoked, disabled, unknown and foreign bindings yield identical inactive entries without account data. No directory searches.
- GET /api/v1/snapshot takes after and limit as query parameters, returns up to 500 ordered changes for that caller including outstanding revocations. The position is a unique per-product cursor. Resume strictly after nextKey. Absent nextKey ends paging. Only advance the durable checkpoint after applying a contiguous set and reconciling gaps.
- Identity signs each delivery for one product with typ sankrav-events+jwt. Deliver 1 to 100 events with at most 4096 UTF-8 bytes per raw payload. Check the byte bound before deserialization, including whitespace. The nine named schemas define payloads. Preserve id, occurredAt and position across retries. The envelope iat and exp may change. Validate the entire batch before durable receipt. Deduplicate per issuer and event ID. Return an EventAcknowledgement with the exact committed acknowledgedIds (0 to 100 unique event UUIDs); omitted IDs remain eligible for retry. Acknowledge durable receipt separately from application. Apply security revocations immediately across gaps, mark uncertainty and reconcile via snapshots. Keep session tombstones. Never let a profile change override revocation.
- POST /api/v1/signals handles LinkEstablished, ProtectedBusinessHistoryEstablished, ReviewStatus and ApplicationDisconnect. Scope to the caller's own binding. Deduplicate by authenticated product and signal ID. Reject conflicting reuse. Return committed true only after durable commit, including retries. Protection only moves to true. Block first business authority until acknowledged. A disconnect cannot clear protection.
- POST /api/v2/review-responses accepts a strict JSON object with `id`, `sub`, `caseId`, `status` and positive integer
  `revision`. The authenticated product must have an open dependency for the subject and case. Use a strictly increasing
  revision per case and product for Ready, Pending or Blocked. Exact retries preserve the original commitment; stale revisions
  and conflicting reuse return conflict. Legacy v1 Ready is accepted only as an initial decision and cannot clear a hold.
  Once v2 is used, new review responses must use v2. Every accepted change invalidates previous case approval.

- Logout uses typ logout+jwt and the back-channel event member with an empty object. Require unique jti, iat, exp, issuer, audience and sid or sub. Require both to match if both supplied. Reject nonce, replay and ordinary ID tokens. Revoke only the addressed bindings, idempotently alongside lifecycle events. Signing out here follows the central session across products. Signing out everywhere revokes all bindings and advances the revision.

## Proof and errors

Bind fresh proof to the same subject, session, scope and server-held operation, with a single-use local reference and a two-minute completion window. Require auth_time within 300 seconds and the operation's accepted method. Demand fresh MFA for factor replacement or recovery changes, never a weaker reset. Final assurance matrix belongs to security before stage 5. Reject subject changes, expired or replayed references, revisions behind a newer event, revoked sessions and older contact evidence. Recheck local membership, permission and business version at commit. New sign-in and sensitive actions require online confirmation. Ordinary online work stops after 300 seconds without fresh status. An outage preserves intent and drafts.

| Code | Consumer action |
|---|---|
| interaction_required | Restart interactive proof |
| link_required | Resolve local association without disclosing candidates |
| contact_required | Prove the requested contact centrally |
| recovery_review | Use the restricted recovery process |
| unavailable | Retain intent and offer retry |
| local_access_denied | Product decision after authentication |
| over_limit | Reject the batch and split at source |
| invalid_proof | Discard and restart |
| stale_evidence | Reconcile before proceeding |
| invalid_client | Deny service access |

Return only code and opaque traceId. Never expose secrets, account lookup results, raw exceptions or contact data.

## Configuration ownership

The 21 named defaults in v1/defaults.json mirror spec section 14. Stage 3 owns SMS spend, shared network and client rate limits. Stage 4 owns key warm-up time and the proposed discovery cache lifetime. Stage 6 measures the proposed 200 status, 100 event, 500 snapshot and 4096-byte limits. Operations sets alert thresholds and operator session lifetime in stage 7. Later switches cover SMS per deployment, individual client disable, delivery per destination and account closure. Signing-key denial must take immediate precedence.

- POST `/api/v2/event-applications` accepts an application receipt only for a negotiated product using its
  signal credential. The receiver sends a stable UUID for each applied event after durable receipt. Send
  the original event UUID, position and UTC instant. An exact retry returns 204. Conflicting claims return
  409. Wait for the provider to record durable receipt before retrying an early acknowledgement. A later
  applied position never acknowledges an earlier gap. A v1 transport acknowledgement alone leaves
  application status unknown.

## Product invitations

`InvitationReference` identifies one product-owned offer version and workspace. `RegisterInvitation`
is sent only over the authenticated back channel. The challenge reference returned in
`InvitationStatus` conveys no authority. `InvitationHandoff` is short-lived and sensitive.
Keep its encoded form in memory until the adapter captures the protected attempt.
`InvitationEvidence` applies to the exact invitation, issuer, subject, session and security and
contact versions. Check its expiry and all local policies at the grant boundary.

An offer-only cancellation uses `InvitationReference`. Its `InvitationStatus` receipt has delivery state
`Cancelled` and returns the existing challenge ID, or the original invitation ID when no challenge exists.

## Bounded acknowledgements and admission

Return a UTF-8 object such as `{"acknowledgedIds":["558831da-1a92-4ca6-8325-df82a0a031d8"]}` within 16 KiB including whitespace. The Worker accepts legacy AcknowledgedIds but rejects duplicate properties, including case variants. Only IDs in the current slice receive credit.

Both signal routes accept up to 8 KiB and share one authenticated product budget. The starting limits are four in flight per product per Host, sixteen total per Host, and a shared one token per second with a burst of 120. A throttle returns HTTP 429, Retry-After in seconds and a Problem with code over_limit. A suspended write returns HTTP 503, Retry-After 300 and code unavailable. Dependency failures can also return 503 with a shorter delay. Neither response is a receipt. Keep the original signal ID, payload and review revision when retrying.
