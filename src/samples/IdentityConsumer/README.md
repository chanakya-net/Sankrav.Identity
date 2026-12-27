# Independent consumer smoke application

Copy this directory outside the Identity tree and use a verified NuGet source mapped to `Sankrav.Identity.*`.
Only the ASP.NET Core adapter is referenced. The client and contracts arrive transitively.
Run `dotnet build -p:IdentityVersion=1.2.0` with the version of your verified packages. Without the property the sample uses
the repository preview. From the Identity repository, `bash scripts/dev/verify-sdk.sh 1.2.0 artifacts/candidate`
checks all three archives and restores the sample using an isolated package cache.

Set ASPNETCORE_ENVIRONMENT to Development and supply a trusted host certificate for your own registered web origin.
Set OperatorIdentity__Issuer, OperatorIdentity__PublicOrigin, OperatorIdentity__Product and OperatorIdentity__ClientId.
Use an exact `/auth/identity/callback`, an isolated private receiver origin and separate secret references under
OperatorIdentity__CredentialReferences for Redemption, Status, Signals and Delivery. Supply actual secret values from
a secret store under Credentials using those reference names. Never print configuration or reuse a production client.
Configure AllowedIssuer and AllowedSubject for one independent test operator.

Start with `dotnet run`. The test page sends a tab-bound challenge and displays a verified allow or deny decision
after checking current status. It never issues application access. The single-process attempt store fails closed on
restart. Verified receiver digests persist under .receipts. Delete this directory only for disposable fixtures.
Use a transactional shared database for a multi-replica product. Terminate the sample after the rehearsal.

## Start unbound on a disposable installation

Supply Binding__Issuer, Binding__Publisher (the private HTTPS origin), Binding__Workload,
Binding__PublicOrigins__0 and Binding__ReceiverOrigin. Set ClientCertificate and ClientPrivateKey to the
paths of the workload PEM files and trust the environment CA. Use a separate private listener and firewall
for the receiver routes. Never expose that origin through the public ingress. Set AllowedIssuer and
AllowedSubject for the synthetic smoke identity only. Omit OperatorIdentity and Credentials.

The process starts without a product or client ID. It keeps one request open for changes to its bindings over
mutual TLS. A pending assignment proves possession of the matching credential versions and keeps sign-in
closed. The same process loads the active profile and acknowledges its generation. Complete a real sign-in
as the allowed test identity to submit a smoke result after checking the current session. This sample
supports the basic sign-in and delivery paths. Invitation-enabled products must additionally implement
IIdentityInvitationCompletion and the /join page before opting into AllowInvitations.
