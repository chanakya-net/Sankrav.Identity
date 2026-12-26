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

## Runtime assignment

Use AddRuntimeSankravIdentity with an IdentityBindingTrust, an mTLS client certificate and the same
IdentityWebRoutes as the startup-configured adapter. Call MapRuntimeSankravIdentity after building
the app. Supply IIdentityAttemptStore, IIdentityCompletion and IIdentityInbox. Host the signed-out page
at LogoutReturnPath. Enable AllowInvitations only with an implemented /join path and
IIdentityInvitationCompletion. Keep callback and receiver paths exact. Restrict receiver access at ingress.
Sibling clients sharing a public origin require a selectClient callback derived from trusted product
routing. The browser cannot nominate a client by header.

Resolve IProductIdentityClient within a request or select an explicit client from IdentityRuntime.Active
for background work. Never hold a connection across requests. After a permitted smoke sign-in checks
both application access and Identity status, use IdentityRuntime.ReportSmokeAsync with the request's
IdentityRuntimeConnection and observed result. Never infer success from a profile acknowledgement.
See src/samples/IdentityConsumer for a Development-only integration.

Enable IdentityBindingTrust.AllowEventConfirmation only when the product can persist and submit
per-event application receipts. Check IdentityRuntimeConnection.EventConfirmation and call
IProductIdentityClient.ApplyReceiptAsync with the original durable receipt after the product commits
the business change. Retry the same receipt on transient failure, including while the provider is
still recording delivery. A transport response alone does not prove application.

Set IdentityBindingTrust.RequireEventConfirmation as well when the product cannot work without those
receipts. The server then refuses a proposed registration whose confirmation is off, so **Check and publish**
fails in Admin before anything is activated. A registration that is already active stays loaded.

Return compact event acknowledgements under 16 KiB and a status-only success for back-channel logout. Browser logout without a matching session-bound ID token hint requires user confirmation at Identity. Preserve registered callbacks and state. Never store a raw token in the browser to bypass confirmation. Product-side session termination is separate.
