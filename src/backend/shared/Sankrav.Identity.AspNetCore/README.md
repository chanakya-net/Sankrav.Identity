# Sankrav.Identity.AspNetCore

Use AddSankravIdentity with an isolated issuer, client, product and exact public origin.
Register IIdentityAttemptStore, IIdentityCompletion, IIdentityInbox and IIdentityCredentialSource in the host.
Call MapSankravIdentityWeb and MapSankravIdentityReceivers explicitly. Restrict receiver endpoints to private TLS ingress.
Provide ASP.NET Core antiforgery with the X-CSRF header and a durable product-specific Data Protection key ring.
Authentication never grants a role. The host must validate online status, enforce approval, persist revocations and issue
its own session only after commit. Never log a callback query, credential, response token, proof or request body.

## Invitation completion

Register `IIdentityInvitationCompletion` and a client-specific invitation credential separately.
Remove the fragment from the product's /join page immediately. POST the in-memory handoff and
tab digest to /auth/identity/invitation with the usual antiforgery header. The SDK binds the
handoff to its protected attempt and requires the original tab on completion. Reject concurrent
signed-in operators, missing local offers and unresolved handoffs. Never fall back to ordinary
enrollment for an unsuccessful invitation. Keep ordinary /auth/identity/start separate.

The regular start endpoint accepts an optional `sharedDevice` boolean. True implies fresh authentication and requests a shared session. An invitation start resumes the specific session that proved the invitation with MFA at Identity. Starting a new session there would invalidate the one-use handoff. Profile and verified email claims are retained only in protected server-side evidence for explicitly configured scopes.

Register `IIdentityFailureCompletion` to receive a normalized callback failure through the same protected,
single-use completion as a successful sign-in. Only a correlated, unexpired attempt can reach this hook,
after proving the tab secret. Valid error codes are `contact_required`, `identity`, `unavailable` and
`mfa_enrollment`. No identity or invitation proof accompanies a failure. Consumers without this hook
retain the existing error redirects. Invalid correlation always goes to the configured error page.

Set `requireMfa: true` on a regular browser start to request guided authenticator enrollment or a second
factor for this attempt. The adapter binds this choice to protected state and independently checks that the
result contains MFA and either TOTP or recovery evidence. Shared-device and forced-fresh flags are independent.
The option defaults to false and is unavailable on invitation starts.
