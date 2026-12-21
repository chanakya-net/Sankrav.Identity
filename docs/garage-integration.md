# Garage sign-in

The confidential `garage-web-<environment>` client is the only Garage registration. Every channel
goes through the Garage API. Reseeding disables retired seed-owned clients, preserving audit history.
Review any operator-managed registration separately. Hosted registrations remain disabled until activation.

## Local setup

Generate the existing Identity development certificates first. In a disposable development project,
run the following commands from this directory's parent. Use the same project name for every step.

```sh
docker compose -p identity-local -f docker-compose.yml -f docker-compose.garage.yml --profile https up --build -d
python3 scripts/dev/prepare-garage.py identity-local "$HOME/.local/share/garage-private/identity"
```

The output must be new and its parent private. The script copies the public CA, issues a 14-day TLS
leaf for both Garage hosts and writes only the five Garage credentials. Mount the handoff read-only.
Keep the CA signing key with Identity. Attach the Garage API and the internal HTTPS receiver to
`identity-local_clients`, with only the latter aliased as `garage-receiver.sankrav.test`.
The issuer is `https://accounts.sankrav.test:8443`. Trust the local CA and resolve both browser origins
to the local HTTPS edge. If operating Messaging on that stack, include its Compose overlay as well.

## Activation

Provision independent values in each environment vault outside Terraform state. The Host reads
`identity--code-redemption--garage-web-<environment>`, `identity--product-invitation--garage-web-<environment>`,
`identity--status-query--garage` and `identity--product-signal--garage`. The Worker reads
`identity--event-delivery--garage`. Give the Garage API access to these five values only.
Set `product_egress_cidrs` to approved receiver ranges and verify private DNS and TLS from the Worker
for `garage-receiver-test.sankrav.com` or `garage-receiver.sankrav.com`. Confirm the two paths
`/internal/identity/events` and `/internal/identity/backchannel-logout` are inaccessible publicly.
Confirm the callback, invite and status flow before enabling real users. Invitation proof requires
recent MFA and is bound to the browser session. Ordinary sign-in allows Garage to enforce MFA per role.

Only the authenticated Garage web registration may offer up to seven days. Other products retain their
24-hour limit. Offer-only cancellations outlive the corresponding maximum even after clock drift.
