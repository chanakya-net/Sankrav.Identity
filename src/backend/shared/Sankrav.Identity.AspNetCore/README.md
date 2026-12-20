# Sankrav.Identity.AspNetCore

Use AddSankravIdentity with an isolated issuer, client, product and exact public origin.
Register IIdentityAttemptStore, IIdentityCompletion, IIdentityInbox and IIdentityCredentialSource in the host.
Call MapSankravIdentityWeb and MapSankravIdentityReceivers explicitly. Restrict receiver endpoints to private TLS ingress.
Provide ASP.NET Core antiforgery with the X-CSRF header and a durable product-specific Data Protection key ring.
Authentication never grants a role. The host must validate online status, enforce approval, persist revocations and issue
its own session only after commit. Never log a callback query, credential, response token, proof or request body.
