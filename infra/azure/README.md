# Identity on Azure

The owner applies Identity infrastructure manually. Manage the [shared cluster](platform/README.md) separately.
Keep secret values out of OpenTofu, including SMTP credentials and the telemetry key. Enter those directly into Key Vault.

## First deployment

This creates billable resources and changes access.

1. In a private copy of `bootstrap/`, fill in `terraform.tfvars` from the example. Set aside `backend.tf`,
   `cluster-trust.tf` and the `cluster_secrets_client_id` output. Run `tofu init` and `tofu apply`.
   Restore `backend.tf` and run `tofu init -migrate-state` with resource group and storage account as
   `-backend-config` values. Allow time for the owner's storage permissions to propagate.
2. Initialize `envs/dev/`. Apply first with `-target=module.database` to check capacity in Hyderabad,
   then without a target. Restore the trust file and output and apply `bootstrap/` again.
3. Temporarily grant yourself Key Vault Crypto Officer and Key Vault Secrets Officer. From the repository root,
   run `python3 scripts/ops/vault_setup.py generate`, then `python3 scripts/ops/vault_setup.py` in a private
   terminal for SMTP and New Relic. Check `python3 scripts/ops/vault_setup.py status` and remove both grants.
4. Allow the database administrator's IP temporarily. As that administrator, run `scripts/db/link-azure-identities.sql`
   using object IDs from `database_logins`. Remove the firewall exception.
5. Follow [Release Identity here](platform/README.md#release-identity-here). Only for an empty database, skip
   `check-database` and start a release to create tables. Expect the apps to be removed until operators exist.
6. Register the public half of the event key with the migrations image's `register-event-key`, then `promote-event-key`.
   Arrange a reviewed way to run these operations first. The platform menu lacks both.
7. Run `python3 scripts/ops/create_admin_users.py` privately for the first two operators. Enroll their authenticators.
   [Release Identity](../../deploy/k3s/README.md#release) again, then start Worker once.
8. Before onboarding products, call Publisher with your certificate and a forged `X-Forwarded-Client-Cert`
   containing another. Confirm Publisher recognizes only your certificate.

## Changes

Initialize `envs/dev/` with the backend settings above. Review `tofu plan` before applying.
Stop if it removes or replaces the database, a vault, an identity or a running app's permissions.
Keep database access restricted to the VM (`cluster_ip_address`). Remove manual firewall exceptions yourself.

### Test a new application

After activation, use Admin's one-time test link to sign in to the real product with the temporary account.
Confirm the product receives the account closure before announcing availability.

### Products receive events on public addresses

Dev requires approved HTTPS receivers and the product secret. Use private receivers in production.
Leave `SessionsEvents__AllowPublicReceivers` and `Publishing__AllowPublicReceivers` off there.

## Dev credential checks

Rotate or deny signing keys through the Identity registry. A direct vault edit sends no notification.
In Dev, restart Host for immediate verification after an encryption or master key change. Otherwise allow up to
an hour. Remove the Dev `CredentialRefresh__FullVerificationSeconds` override and redeploy for five-minute checks.

Compare `identity.credentials.checks`, `identity.credentials.registry.unchanged` and `identity.vault.reads`
with Key Vault requests. SDK retries and initialization can make Azure counts higher.

## Logs, traces and alerts

Check New Relic EU for Host and Worker. For job and early startup failures, use `k3s kubectl logs`
on the VM in `identity` and `identity-ops`. Confirm budget email delivery and check for
`insights-logs-auditevent` in the bootstrap audit account after deployment.

To change OTLP/HTTP provider, update `OTEL_EXPORTER_OTLP_ENDPOINT` and the `otlp-headers` vault item
(for example `api-key=<license key>`), release and recreate dashboards and alerts.

Create these alerts in the provider once logs arrive:

| Service | Alert when a log message contains |
| --- | --- |
| `Sankrav.Identity.host` | `Signing key unavailable:`, `retaining non-denied`, `Skipping unreadable non-active signing key`, `retaining verified JWKS set` or `serving partial JWKS set` |
| `Sankrav.Identity.worker` | `Delivery setting refresh failed`, `Event outbox lag alert`, `Event outbox quarantine alert`, `Event delivery escalated`, `signing_key_unavailable` or `issuer_unconfigured` |

## Checks without Azure

```bash
cd infra/azure
tofu fmt -check -recursive
for root in bootstrap envs/dev platform/bootstrap platform/dev; do
  tofu -chdir="$root" init -backend=false -lockfile=readonly
  tofu -chdir="$root" validate
  tofu -chdir="$root" test
done
```

After changing a provider version, refresh the lock file for every platform in use:
`tofu providers lock -platform=linux_amd64 -platform=linux_arm64 -platform=darwin_arm64`.
