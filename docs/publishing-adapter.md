# Connect a running ASP.NET Core application

The runtime adapter starts without a product name or client ID. It keeps browser sign-in and private delivery closed until Identity returns an active profile for this server. Preparing the adapter is a one-time application integration. Publishing a client after that uses Identity Admin.

## Before an operator starts

1. Follow [server preparation and approval](server-authority.md). Have the platform team verify the owning team, workload certificate, public origins, private receiver origin, DNS addresses, evidence reference and expiry in the independent workload directory. The directory and the product use different certificates. Never give the product directory authority.
2. Make the publisher and issuer reachable through trusted HTTPS. Install the environment's CA. Keep the workload certificate and its private key on the server. Restrict the receiver at the network boundary to the Identity delivery network. A host header check alone cannot enforce private access.
3. Implement the product interfaces below. Agree the sign-in and signed-out paths, the two receiver paths and the capabilities the product actually supports. Deploy that integration once.
4. Verify that ordinary product membership checks still run after Identity authentication. Prepare an authorized test account for post-activation smoke. Keep synthetic rehearsal traffic on a separate issuer.

## Where to find the Server ID

The deployment owner chooses a stable, unique name per backend and environment, such as
`inventory-web-prod`. Use the same value for `IdentityBindingTrust.Workload` on every replica.
For an Azure deployment, expose the name as a non-secret deployment output called `identityServerId`
and pass the same value to your adapter. The output name is an example your team can adopt.
The adapter does not discover the name from Azure. If your deployment has no such output, check
the configuration used to construct the adapter. Have the owner share the workload name, owning
team, public and private origins and SHA-256 fingerprint of the client certificate with the operator.
Keep the certificate private key on the backend.

## Register the adapter

Use the ASP.NET Core package built from this release. The following example assumes the application has loaded its trust settings and X.509 client certificate through its protected deployment configuration.

```csharp
var trust = new IdentityBindingTrust(
    issuerOrigin, publisherOrigin, workloadName, [publicOrigin], privateReceiverOrigin)
{
    AllowInvitations = supportsInvitations,
    AllowEventConfirmation = supportsEventConfirmations
};
builder.Services.AddRuntimeSankravIdentity(
    trust, workloadCertificate, new IdentityWebRoutes(["/home"], "/finish", "/error"));
builder.Services.AddScoped<IIdentityAttemptStore, ProductAttempts>();
builder.Services.AddScoped<IIdentityCompletion, ProductAccessPolicy>();
builder.Services.AddScoped<IIdentityInbox, ProductInbox>();
if (supportsInvitations)
{
    builder.Services.AddScoped<IIdentityInvitationCompletion, ProductInvitations>();
}
var app = builder.Build();
app.MapRuntimeSankravIdentity();
```

Use exact HTTPS origins without a trailing slash. The workload must match the independently attested principal. The defaults are `/auth/identity/callback`, `/auth/identity/signed-out`, `/internal/identity/events` and `/internal/identity/backchannel-logout`. For custom paths use the corresponding `IdentityBindingTrust` properties. Serve the signed-out page in the product. Expose the callback publicly and keep both receiver paths on the private network. The adapter serves HEAD probes for its three routes even while unbound. Those probes establish reachability only.

- **Attempt store**. Persist opaque encrypted attempts and evidence with atomic claim, stage, take and cancellation across replicas. Share data protection keys across instances of the same application. A changed callback or generation invalidates the outstanding browser attempt.
- **Product completion**. Validate current session status and enforce local authorization before issuing a product session. A valid Identity sign-in alone grants no product access.
- **Inbox**. Check the signed events and logout tokens through the adapter. Record an idempotent durable result before returning success. Use the product session store to revoke access.
- **Invitations**. Enable only with a working `/join` page and invitation completion implementation. Accept the verified evidence once. Check the product offer and require MFA.
- **Application receipts**. Check `IdentityRuntimeConnection.EventConfirmation`. Commit a stable receipt ID, event ID, position, application time and outcome with the actual business effect. Submit through `IProductIdentityClient.ApplyReceiptAsync` and retry the identical receipt after transient failures. The provider might still be recording transport delivery.
- **Smoke**. After an authorized test sign-in, check the callback, code redemption, current status and product access. Call `IdentityRuntime.ReportSmokeAsync` with the request's connection and the actual outcome. Limit this to the designated smoke account and run. A failed smoke is distinct from a failed activation.

## What changes at runtime

The adapter reads `GET /binding` over mutual TLS every two seconds, using an ETag after a successful read. A 204 response clears the assignment. An invalid or unavailable response leaves the last working snapshot in place. Only the publisher can assign profiles. The adapter verifies exact origins, issuer, workload, scopes, required paths, capabilities and purpose-specific names before resolving credentials. Pinned digests must match every credential before the adapter can acknowledge a candidate.

A pending client has generation zero and cannot be selected by product code. An active client has a positive generation. The adapter swaps complete profiles and their discovery, key and credential caches atomically. Use the scoped services for an HTTP request. Background jobs should select the intended client from `IdentityRuntime.Active` for each operation. When several clients share one public origin, pass a trusted product-side `selectClient` callback. Ambiguous browser requests fail closed. Logout client hints only select the verifier. The receiver must still validate the product credential and signed audience.

## Disposable consumer

See [IdentityConsumer](../src/samples/IdentityConsumer/README.md) for a Development-only example with browser state, local access checks, smoke reporting and durable application receipts. It has no invitation workflow. Build the independent package consumer using `bash scripts/dev/verify-sdk.sh` after the Release build. Do not run this sample on the user's local handoff stack.
