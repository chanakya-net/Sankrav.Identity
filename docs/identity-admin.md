# Identity Admin and the customer portal

Sankrav Identity runs two separate web entry points. Customers manage their own sign-in at `/Account` on Identity Host. Named operators use the private Angular console on a separate .NET 11 host with mandatory MFA. Browser code never needs an internal platform key. The administration deployment supplied here is for isolated local use.

## Local setup

Use [guided publishing](publishing.md) for a new installation. Run the following once with the previous Identity services stopped.

```sh
bash scripts/dev/start-publishing.sh local
```

The local issuer uses `https://accounts.sankrav.test:8443`. The local CA is `.local-certs/guided-local/ca.pem`.
Keep this local trust separate from other environments.

Open [Identity Admin](https://localhost:8543/). The startup script provisions two independently credentialed synthetic operators under `.local-certs/guided-local/admin/`. The first two lines of the private `login.txt` or `reviewer-login.txt` are the operator identifier and password. Its third line is a sensitive authenticator seed. Keep that file local, separate from source control and build logs. To display the current code for this synthetic account only, run the following command.

```sh
python3 scripts/dev/operator-code.py --guided
python3 scripts/dev/operator-code.py --guided --reviewer
```

A code can be used once. Wait for the next 30-second interval if it was just consumed. Never copy this local MFA arrangement to a hosted deployment. Operator sessions expire after 15 minutes idle or four hours absolute. Confirm each protected change with the password and a new code. This rotates the session and binds a single-use, five-minute proof to the reviewed action. A customer login cannot grant operator access.

The Admin Dockerfile compiles Angular from the current sources and frozen lockfile in a pinned Node and Bun
build stage. Only the production browser output goes into the runtime image. Local Compose uses those embedded
assets. Rebuild the image after frontend changes. The image build checks the nonce marker before packaging.
Apply the provider migrations and the two Admin schema scripts in the order in the
[completion runbook](platform-completion-runbook.md). The local startup script applies the Admin scripts on the
selected synthetic project. Use independent enrollment and restricted key custody for any hosted deployment.

## Browser workflows

See the [workflow guide](ui-coverage.md) for enrollment, customer case custody, rollout reviews and workstation maintenance.
For hosted installations provision separate non-owner logins `identity_enrollment` and `identity_case_custody`.
Apply `scripts/db/server-changes.sql`, `scripts/db/enrollment.sql` and `scripts/db/case-custody.sql` after Admin workspace
and publisher grants. Configure the two restricted connection strings using the deployment secret store.
Local guided installation performs these steps and provides a separate synthetic case custodian.

## Supported actions

| Section | What an operator can do |
| --- | --- |
| Users | Search by display name or ID prefix, filter by state, inspect masked contacts, session counts and connected products. Review disable or enable, withdraw a verified contact or revoke exactly one reviewed customer session. |
| Operators and Roles | Propose and independently review grants, suspensions, invitations and factor recovery. |
| Cases | Claim or transfer, review evidence, decide independently and perform separately gated activation. |
| [Servers](server-authority.md) | Request or renew a server. A different global reviewer checks certificate and network evidence and approves or rejects the request with fresh MFA. |
| Applications | Inspect registered destinations and turn client sign-in on or off. Manage confidential web drafts, hold new admissions or propose rollback. Request verification, testing and activation by the restricted publisher. |
| Audit | Page through masked events, filter by time and attribution, and request short-lived exports with a separate grant. The UI renders readable action names while retaining stable audit codes in storage. |
| Settings | Change the idle fallback interval, SMS delivery, lifecycle delivery, authenticator enrollment and emergency admission. Propose or approve a tighter session lifetime. Other seeded settings are read-only where enforcement or authority differs. |
| Signing keys | Inspect OIDC and event registries, stage a key, promote it after overlap, retire a previous key or deny a compromised key. Provision private key material before registration. Supply only the event public JWK. Never submit a private key. |
| Delivery | Pause or resume product events and per-client logout. Replay 1–500 consecutive retained delivered or quarantined positions for one product. |

Disable atomically revokes active central sessions and emits lifecycle notifications. A downstream acknowledgement confirms receipt only. Enable requires a new login and preserves outstanding verification requirements. Closure requires a separate grant and enabled deployment gate. It permanently closes the account and is distinct from deletion review, legal retention and data erasure.

Every change uses a reason, a fresh permission check, version guard and operation identifier. Check the result or audit if a response is lost. Do not enter personal data or credentials in reasons. Independent pre-production review is needed for permission assignments, key custody, retention, abuse controls and monitoring. Durable actor versions invalidate affected sessions across replicas. A separate database role reads authenticators. Use distinct origins, TLS, dedicated data protection keys and external secret storage for a deployed system.

## Development and verification

- Angular uses OnPush, external HTML templates, Angular signals for local interactions and NgRx Signal Store for directory and operations data. The same-origin UI consumes `/admin/v1`. New features require their own grants. Enforce them server-side.
- The shared UI sources in `src/frontend/shared/ui` are owned by Identity. They were adapted from Retail `c69dfd593` with local paths, storage IDs, copied controls and local font notices. The brand kit is in `src/frontend/identity-admin/public`. Keep the original attribution files.
- Run `python3 scripts/dev/sync-account-assets.py` after changing shared tokens, startup, fonts or branding. The `--check` option compares standalone Razor assets against the owned originals. Native Razor appearance controls preserve the small customer bundle. The two origins keep independent browser preferences.
- Use `dotnet build Sankrav.Identity.slnx -c Release` and `dotnet test --solution Sankrav.Identity.slnx`. The operator integration suite provisions isolated PostgreSQL databases. Do not exercise destructive actions against a shared account.
- With a running local deployment, Chromium and the synthetic Alice customer fixture, run `bun run test:admin-browser`. Use `CHROMIUM_PATH` to select a local Chromium executable. This check consumes one code, checks the operator workspaces, exercises review without saving, checks responsive behavior and signs out its own session. Login and search create operator audit records.
- Run `docker compose -p identity-operator -f docker-compose.admin.yml stop` to stop the console independently. Retain the data, audit, credentials, key rings and provider service. Reopen only with a schema-compatible build.

## Invitation limits

In **Applications**, expand a registration and select **Change invitation limit**. Enter a different
whole number of days between 1 and 30 and a reason. Confirm the impact and supply a fresh operator
code and password. This action requires `applications.manage` for that product. Use `applications.read`
to inspect the current limit and recent changes. One operator can apply the change immediately.
Sign-in stays enabled, existing offers keep their deadlines and the published addresses stay unchanged.

The change and audit event commit together. To verify the change, expand the application again and
check the time, operator, old and new values and reason. If another operator changed the record first,
refresh and review the current value before trying again. The invitation allow-list is still configured
by the Host deployment.
