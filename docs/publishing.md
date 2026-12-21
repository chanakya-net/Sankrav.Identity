# Guided application publishing

## Fresh local installation

Run `bash scripts/dev/start-publishing.sh local` from the repository root. This creates a new Compose project
`guided-local`, separate volumes, private credentials and a fresh CA. It never imports an application. Keep
prior Identity services stopped and their old stores separate. The launcher does not issue a volume deletion,
start a product, attach an existing server or perform discovery. Repeating initialization preserves live decisions.
The migration job installs the schema and initializes the platform. The bootstrap step applies the Admin and
publisher grants as the owner, then enrolls two independent local MFA operators and a separate case custodian.

Open [Applications](https://localhost:8543/#/applications) with the local [operator credentials](identity-admin.md).
The private directory on disk is `.local-certs/guided-local/admin/`. The first two lines of `login.txt` and
`reviewer-login.txt` identify each operator and their password. Use `python3 scripts/dev/operator-code.py --guided`
or add `--reviewer` to display a single-use code. Keep all credential files private. The TLS root for this
environment is `.local-certs/guided-local/ca.pem`. The sign-in issuer is `https://accounts.sankrav.test:8443`.
Use private local resolution for that hostname. The loopback mail sink is available on port 8125.
The unauthenticated health check only reports readiness.

For automated work use `bash scripts/dev/start-publishing.sh lab`. This uses its own issuer, private addresses,
database, keys, two Hosts, two Workers, Admin on port 18543 and a binding listener on port 18643.
Do not use the manual handoff installation for automation. The lab is a disposable test installation.
The browser tests in [wizard evidence](evidence/publishing/wizard.md) and
[delivery evidence](evidence/publishing/delivery.md) each use separate ephemeral installations.

## When the server list is empty

Choose **Save and open Servers** from the application draft, or open **Servers** in the navigation.
A global operator with application management rights can propose a backend for independent approval.
The backend must already have a workload certificate and the runtime adapter. Follow the
[server preparation and approval guide](server-authority.md) to request, check, withdraw or renew an approval.
A different global reviewer chooses **Approve** or **Reject** in Servers and confirms the decision
with an independent evidence reference and fresh MFA. The publisher rechecks the decision before
updating the directory. Use **Return to saved draft** after approval and select the server. The server request cannot publish a client.

## Roles and handoff

1. A global manager chooses **Publish your first application**. Save a partial draft before all prerequisites are present.
   The team must supply a confidential web adapter, domain evidence, a workload certificate and separate receiver routes.
   An unbound server cannot start a registration. See [adapter integration](publishing-adapter.md).
2. Use the suggested client name or a unique approved name. Check the public and private paths and review each sign-in
   option. Verify the affected siblings before changing event confirmation. Submit with a reason.
3. A different operator reviews the frozen version with fresh MFA, returns it for correction or approves it.
   The approver can run subsequent steps with the required grants. A return clears the pending submission.
   An approval lasts at most 24 hours. Each execution request expires with its five-minute proof.
4. **Run checks** verifies the inventory, approved DNS answers, TLS, exact routes and key access.
   **Publish for testing** stages the candidate separately. The current client continues to serve users.
   **Run final checks** awaits the independent rehearsal service as well as the target checks.
   A missing service or reader blocks release. Never supply synthetic success to unblock a live environment.
5. **Activate application** rechecks grants, evidence, invitation edits and holds. Watch **Applying** for the
   registry observations, workload acknowledgement and permitted smoke result. A failed smoke holds sign-in.
   For recovery, propose a prior safe configuration as a new revision, repeat review and checks, then separately
   authorize the replacement under the current hold. Leave logout and event delivery running unless explicitly paused.
6. In **Settings → Event delivery**, choose a positive whole number of minutes. **Restore default** proposes 10.
   Review the effect on missed notifications, record a reason and confirm with fresh MFA. Check applied worker counts.

## Independent trust and rehearsal

The restricted service has its own `identity_publisher` database login. Apply `scripts/db/admin-workspaces.sql` after Admin governance, then
`scripts/db/publisher-grants.sql` followed by `scripts/db/server-changes.sql` before starting either service. Set `Publishing:Zone` to the same approved DNS suffix on Admin and Publisher. Restrict publisher HTTPS to the private network. For local diagnostic requests from the host use `https://localhost:8643`. A server with the runtime
adapter must use `https://identity-publisher.sankrav.test:8443` on the prepared clients or receivers network.
Product origins and receiver origins require **HTTPS on port 443** in every environment, including local Docker.
The issuer and publisher use distinct platform ports. The lab issuer uses 18443 inside and outside Docker. TLS requires a client certificate. The service pins the SHA-256 leaf fingerprint
to the directory authority, the independent rehearsal runner or the approved workload. Each role must use
a distinct certificate. Keep the directory and rehearsal keys outside Admin and the products. The local
installer creates these two service identities under the environment directory for integration teams.

- For direct inventory provisioning the directory authority alone calls `PUT /directory` after verifying owner and DNS control. The JSON fields are
  `workload`, `owner`, `environment`, `publicOrigins`, `receiverOrigin`, `approvedAddresses` (private),
  `publicAddresses`, `evidence`, `expiresAt` (UTC) and `certificate` (uppercase SHA-256 of the workload leaf).
  Renewal produces a new version. Issue an independent attestation with a maximum lifetime of 90 days.
  Restrict public and private HTTPS to distinct approved ranges and the configured suffix. No arbitrary URLs,
  ports, vault references or command lines are accepted by the queue.
- The workload calls `GET /binding` with an optional ETag, fetches its own versioned credentials and posts
  `/binding/{candidateId}/ack`. An unbound request returns 204. It never creates a setup or product.
- A separately provisioned rehearsal runner with its pinned client certificate polls `GET /rehearsals`.
  It must use the returned candidate and operation, substitute a separate issuer, synthetic accounts, mail sink,
  database, test workload and credentials, run the same release, and retain a trace of substitutions keyed by
  the evidence reference. It posts `/rehearsals/{operation}` with `digest`, `issuer`, `evidence` and a `results`
  object. The boolean keys are `callback`, `pkce`, `status`, `signals`, `logout`, `events` and, when selected,
  `invitations`, `confirmation`, `enrollment`, `freshSignIn`. Reports are immutable per operation. The private API
  authenticates the runner and binds the result to the staged credential set. The operator cannot supply a report.
  The fresh handoff intentionally contains no product runner or synthetic accounts.

## Hosted deployment prerequisites

Do not enable production publishing until the isolated rehearsal and operational checks have passed.
OpenTofu provisions separate product-only Host and Worker vaults, private endpoints and the publisher identity.
Deploy the publisher image in the controlled network with the output identity, `AZURE_CLIENT_ID`, its own
database connection and Kestrel server certificate. Keep platform secret stores separate. Configure
`IdentityPlatform:IssuerUri` and the following `Publishing` settings at environment scope.

- `Environment`, `Zone`, `ReceiverNetwork`, `PublicNetwork`, `HostVault`, `WorkerVault`
- `DirectoryCertificate`, `RehearsalCertificate`, `RehearsalIssuer`
- `HostCount`, `WorkerCount` and `Enabled` (defaults to false)

Restrict publisher outbound access to private PostgreSQL, DNS, the two product vaults and the two
approved network ranges on HTTPS. Workload and Admin must not share publisher credentials.
Retire replica observations only after confirming the instance left the serving pool. Treat stale observations
as a rollout delay. Disable new work with the publisher switch during incident response. Effective registrations
remain authoritative. Keep the deployment approval process separate from the operator workflow.

For permanent scale-in, the directory service can attest a departed instance by posting its `kind` (host or worker),
`instance` and non-sensitive `evidence` reference to `/directory/retire-replica`. Both observation clocks must
be stale for at least 30 seconds. This never reduces the configured minimum number of live observers.
A temporarily disconnected replica continues to block success. A returning process registers its next observation.
