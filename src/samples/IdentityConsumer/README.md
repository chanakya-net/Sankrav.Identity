# Test a published Identity integration

Use a disposable Development environment and a synthetic operator. Copy this directory outside the
Identity checkout. Map `Sankrav.Identity.*` in NuGet to a trusted feed containing all three packages
from the same [verified release](https://github.com/chanakya-net/Sankrav.Identity/releases).
Build with `dotnet build -p:IdentityVersion=1.2.0`, substituting the release you verified.

Set `ASPNETCORE_ENVIRONMENT=Development`, `AllowedIssuer` and `AllowedSubject` for the test account.
Use a trusted HTTPS certificate for the registered web origin. Restrict the separate receiver listener
to Identity at the firewall. Choose one registration method.

- **Existing client.** Set `OperatorIdentity__Issuer`, `OperatorIdentity__PublicOrigin`,
  `OperatorIdentity__ReceiverOrigin`, `OperatorIdentity__Product` and `OperatorIdentity__ClientId`.
  Register the exact `/auth/identity/callback` URL. Under `OperatorIdentity__CredentialReferences`,
  provide separate references for Redemption, Status, Signals and Delivery. Supply values through
  a secret store under `Credentials` keyed by those references.
- **Publisher assignment.** Omit `OperatorIdentity` and `Credentials`. Set `Binding__Issuer`,
  `Binding__Publisher`, `Binding__Workload`, `Binding__PublicOrigins__0` and `Binding__ReceiverOrigin`.
  Trust the environment CA and set `ClientCertificate` and `ClientPrivateKey` to the workload PEM
  paths. Have the operator approve and activate the assignment before testing sign-in.

Run `dotnet run --no-build`. Verify the designated account is allowed and another test account is
denied. Stop the sample afterwards. Keep `.receipts` across restarts until the rehearsal ends.
