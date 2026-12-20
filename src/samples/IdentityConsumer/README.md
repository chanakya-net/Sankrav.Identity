# Independent consumer smoke application

Copy this directory outside the Identity tree and use a private NuGet source mapped to `Sankrav.Identity.*`.
Only the ASP.NET Core adapter is referenced. The client and contracts arrive transitively.
The CPU-only build check runs via `scripts/dev/verify-sdk.sh` from the Identity repository after a Release build.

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
