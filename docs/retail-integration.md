# Retail sign-in

The Retail API holds the confidential `retail-web-<environment>` registration for every channel.
Reseeding disables the old seed-owned public clients. Check any operator-managed records separately.
Outside local development the web registration remains disabled until activation.

## Guided registration and authenticator setup

When Retail asks for two-step verification, a new customer confirms their email in the same
browser and goes straight to authenticator setup. A customer with a recent primary sign-in
also goes straight to setup. Older proof must be renewed before changing the account.

After setup, save the recovery codes before selecting **Continue to Sankrav Retail**.
The enrollment transaction ends the setup session. Sign in again and enter a fresh
authenticator code to finish the same Retail request. The setup code has already been
used and cannot be replayed. Wait for the app to display its next code. On a shared
device the page omits the copy and download controls. The invitation journey is unchanged.

The Host settings `Accounts:BoundEnrollmentClients` and `Accounts:SignInAfterGuidedSetupClients`
use exact confidential client IDs. Local settings and OpenTofu opt Retail into both, and Garage
into the first only. Keep both entries for Retail when overriding these lists.

## Upgrade order

Provision the Retail secret names listed in the OpenTofu host and worker roles in Key Vault before
applying the role assignments. Apply the Identity migration, update the expected migration setting
to the latest migration ID and reseed. Run `scripts/db/admin-workspaces.sql` after `admin.sql` before
starting the new operator build. Its readiness check requires the invitation history and grants.
Keep the Retail registration disabled outside local development until the private receiver is ready.

## Local setup

Use the existing local Identity CA or generate it with `bash scripts/dev/setup-local-https.sh` on
a fresh checkout. Keep existing product overlays when sharing a development project. For example,
on a stack already running Messaging and Garage, use the following commands.

```sh
docker compose -p identity-local -f docker-compose.yml -f docker-compose.messages.yml \
  -f docker-compose.garage.yml -f docker-compose.retail.yml --profile https up --build -d
IDENTITY_PROJECT=identity-local bash scripts/dev/start-operator-admin.sh
python3 scripts/dev/prepare-retail.py identity-local "$HOME/.local/share/retail-private/identity"
```

Run the migrations and seed before starting the operator console. Use a new output directory under
a private parent for the handoff. Mount the five Retail credentials, public CA and TLS leaf files
read-only. Keep the CA key with Identity. The browser uses `https://retail.sankrav.test:9443`
and `https://accounts.sankrav.test:8443`. Attach the Retail API and receiver to `identity-local_clients`
and assign the private receiver alias `retail-receiver.sankrav.test` to the receiver alone.
The Worker needs private HTTPS access for event batches and back-channel logout. Verify neither path
is reachable through the public edge.

## Hosted activation

Provision separate secrets for every environment. The Host requires
`identity--code-redemption--retail-web-<environment>`, `identity--product-invitation--retail-web-<environment>`,
`identity--status-query--retail` and `identity--product-signal--retail`. The Worker requires
`identity--event-delivery--retail`. Grant Retail's API access only to these five product credentials.
Verify approved egress ranges and private DNS and TLS for `retail-receiver-test.sankrav.com`
or `retail-receiver.sankrav.com` before activating the registration. Confirm the callback, invitation,
status and logout journeys. See [invitation limits](identity-admin.md#invitation-limits).
