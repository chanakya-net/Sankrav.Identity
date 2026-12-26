# Identity on Azure

OpenTofu configuration for the Dev environment: database, vaults and identities. The apps run on the k3s cluster, see
[`deploy/k3s`](../../deploy/k3s/README.md). PostgreSQL runs in Hyderabad (India South Central), everything else in Central India.

| Folder | Contents | Applied by |
| --- | --- | --- |
| `bootstrap/` | Resource group, state and audit storage, the two GitHub identities and their permissions | The owner, by hand |
| `envs/dev/` | Database, vaults, app identities, access log and budget | The owner, by hand |
| `modules/` | Database and vault building blocks used by `envs/dev` | – |
| `platform/` | The VM and k3s cluster for all Sankrav products, with its own state and approval. See its [README](platform/README.md) | – |

## No stored logins

- Each app signs in to PostgreSQL and Key Vault with its own managed identity. Password login is off on the server.
- No workflow changes this configuration. The two GitHub identities in `bootstrap/` are left from the time on Container Apps, and unused.
- Signing keys are created inside Key Vault and never leave it. The apps ask the vault for each signature.
- Two credentials remain, because outside providers need them: the SMTP login and the telemetry key. Both are stored only in
  Key Vault.

OpenTofu knows the names of vault items but never their values.

## First deployment

These steps create billable resources and change access.

1. **Bootstrap.** Copy `terraform.tfvars.example` to `terraform.tfvars` in `bootstrap/` and fill it in. The state storage does
   not exist yet, so temporarily move `backend.tf` aside, run `tofu init` and `tofu apply`, put the file back, then run
   `tofu init -migrate-state` with the resource group and storage account as `-backend-config` values. Azure can take a few
   minutes to activate the owner's access to the state storage. `cluster-trust.tf` and the output `cluster_secrets_client_id` look up what
   step 3 creates, so leave both out until then.
2. **Database first.** In `envs/dev/`, apply with `-target=module.database`. This shows early whether Azure has
   capacity for the server size in Hyderabad.
3. **Everything else.** Apply without a target. Then put `cluster-trust.tf` and its output back, and apply `bootstrap/` again.
4. **Vault contents.** Give your account the "Key Vault Crypto Officer" and "Key Vault Secrets Officer" roles on the vault, and
   remove them afterwards. Then run `python3 scripts/ops/vault_setup.py generate` for the keys and random secrets, and
   `python3 scripts/ops/vault_setup.py` in your own terminal to paste the email login and New Relic license key. The
   `status` command shows what is missing. `otlp-headers` holds the provider's header, such as `api-key=<license key>`.
5. **Database roles.** Run `scripts/db/link-azure-identities.sql` as the database administrator, with the object IDs from
   the `database_logins` output. The administrator's own address needs a temporary firewall rule.
6. **Cluster and tables.** Follow **Release Identity here** in the [platform's README](platform/README.md). The database is empty, so skip
   `check-database` and start a release. It makes the tables. Then it removes the apps again, because Admin and Publisher cannot start
   before step 8.
7. **Event key.** The first deployment registered it with the commands `register-event-key`, with the key's public half, and
   `promote-event-key` of the migrations image. The platform workflow offers neither, so add them there before you need a new event key.
8. **Operators.** Create the first two with `python3 scripts/ops/create_admin_users.py`, in your own terminal. You type both passwords, and
   it shows a setup key for the authenticator app. Admin and Publisher stay unready until both users exist.
9. **Apps.** Start **Release Identity** again, then **Maintenance - start Worker**, see [`deploy/k3s`](../../deploy/k3s/README.md).
10. **Before any product connects,** call Publisher with a certificate of your own and a forged `X-Forwarded-Client-Cert` header that holds
   another certificate. Publisher must see only your own.

## Changes

In `envs/dev/`, run `tofu init` with the resource group and storage account as `-backend-config` values, and then `tofu plan`. Read the
plan before you apply it. It must never delete or replace the database, a vault, an identity or a permission of an app that runs.

Only the VM may connect to the database (`cluster_ip_address`). A firewall rule that you add by hand in Azure is not tracked here, so remove
it yourself.

### Test a new application

No test service or script is needed. After activation, Admin offers a one-time test link. Identity creates a temporary account, and
the operator uses it to sign in to the real application once. Identity then closes the account and waits until the application has
received that change. A new application accepts only this account until the test passes. It then opens for everyone automatically.

### Products receive events on public addresses

Identity sends account changes and sign-out notices to each product. By default it accepts only private network addresses. Dev has no
private network, so Worker runs with `SessionsEvents__AllowPublicReceivers`, and Publisher with `Publishing__AllowPublicReceivers`.
Identity still requires HTTPS, an address approved for that product, and the product's secret.

Leave both settings off in production, and use a private network there.

## Dev credential checks

The Host loads all credentials and verifies the persisted Data Protection key ring at startup.
PostgreSQL notifications and listener reconnects trigger a registry comparison. Each Host also checks
the registry and reads the signing keys every five minutes, even when the registry has not changed.
The Dev Host sets `CredentialRefresh__FullVerificationSeconds=3600` to read the encryption key and
verify the Data Protection ring hourly. Other environments default to 300 seconds.

Use the Identity key registry for signing key rotation and emergency denial. A direct vault edit
does not emit a registry notification. In Dev, detection of a direct encryption or master key
change can take up to an hour during healthy operation. Restart the Host for an immediate full
check. To restore five-minute full verification, remove the Dev override and deploy the updated
Host configuration. Failed checks retry after 5, 10, 20, 40 and then 60 seconds.

Compare `identity.credentials.checks`, `identity.credentials.registry.unchanged` and
`identity.vault.reads` with Azure Key Vault request metrics. The read counter tracks logical
SDK reads and excludes SDK retries and internal client initialization.

## Logs, traces and alerts

Host and Worker send logs, traces and metrics over OTLP to New Relic's EU region. Personal data and credentials are masked before
anything leaves the app. Azure stores no app logs.

**To change provider,** set `OTEL_EXPORTER_OTLP_ENDPOINT` in `deploy/k3s`, replace the `otlp-headers` secret and release again. No code or
image changes are needed if the provider accepts OTLP over HTTP. Dashboards and alerts must be recreated there.

Azure keeps only what it alone can see:

- Budget alerts, sent to `alert_email`. Alarms of the VM and the web addresses belong to the platform.
- The Key Vault access log, kept for 90 days in the bootstrap's audit storage account. After the first deployment, confirm that
  the `insights-logs-auditevent` container appears there.

Job output, and errors from an app that stops before it can send logs, are only in the cluster: `k3s kubectl logs` on the VM, in the
namespaces `identity` and `identity-ops`.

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
