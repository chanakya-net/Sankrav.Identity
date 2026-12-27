# Sankrav.Identity.Client

Pin each environment's HTTPS issuer and registered callback. Keep separate credentials per purpose
in server-side secret storage. Test receiver routing, TLS, key denial and credential rotation before
admitting real users. Never trust a key location supplied by a token.

Bind accounts by exact issuer and subject, never by contact information. Keep single-use correlation
and replay protection durable. Exchange each code once. If the outcome is uncertain, restart sign-in.

The product owns permissions, membership and revocation. Require a current online status check for
new sessions and sensitive actions. For ordinary work, stop after five minutes without fresh status,
measured from Identity's evaluation time. Preserve drafts during outages. Relax the client MFA
requirement only when the product enforces its own second-factor policy.

Bind fresh proof to one server-held operation, subject and session. Reject replay or newer revocation
evidence. Recheck local permission and business state at commit.

## Retries

On HTTP 429 or 503, persist the next attempt using the longer of local backoff and `Retry-After`.
Preserve the original ID, payload and review revision. Park repeated failures for operator review.
Keep protected business operations blocked until Identity confirms the protection signal.

Retry invitation registration with the same offer, expiry and destination. If withdrawing an offer
whose registration may still be in flight, cancel by its original reference and require a cancellation
receipt. Before granting membership, recheck the exact offer, subject, session, security and contact
versions against current policy.
