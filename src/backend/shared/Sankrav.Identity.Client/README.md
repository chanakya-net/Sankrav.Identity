# Sankrav.Identity.Client

.NET 11 relying-party client for the Sankrav Identity v1 protocol and negotiated product application receipts. Register a pinned deployment and implement the credential source. The host owns durable correlation, authorization, session and inbox state. Keep credential values in deployment custody.

Never retry code redemption. Retry a signal or application receipt only with its original immutable ID and content. Apply verified lifecycle events and logout instructions transactionally before acknowledging delivery.

## Compatibility and verification

The prerelease 1.1 package line targets .NET 11, using IdentityModel 8.23 for OIDC and JWS validation. The client currently requires configured openid-only scopes for the Messaging integration, a pinned HTTPS issuer and callback, distinct purpose references, and an explicit MFA method policy. An optional receiver origin permits a separate deployment-owned private HTTPS host. Denied key IDs are checked before key-cache use and again after refresh. Provider cache ages are upper bounds; unknown-key refresh is coalesced and has a failure cooldown.

Synthetic local PostgreSQL integration exercises the actual Identity Host: account enrollment and MFA, fresh authorization with S256, exact issuer on successful and error callbacks, one confidential redemption, normalized ID-token validation, status, LinkEstablished signals, and admission hold versus client disable. The Worker reader accepts the public EventAcknowledgement wire shape. Unit tests cover malformed and misaddressed tokens, separate keys, stale status, incomplete snapshots, credential separation and concurrent key refresh. Test fixtures do not contact hosted Identity or external messaging endpoints.

Product adapters own durable attempts, proof and session state, replay suppression, inbox transactions and status freshness policy. The SDK supplies the authoritative evaluated-at instant from the status response. Apply a negotiated application receipt only after durable application of the original event. Before enabling hosted clients, verify private receiver routing, TLS, key and purpose credential rotation, and controlled admission in the actual deployment. Do not assume successful compilation authorizes a provider release.
