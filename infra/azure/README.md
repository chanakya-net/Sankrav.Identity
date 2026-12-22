# Identity on Azure

OpenTofu configuration for the Dev environment. The apps run on Azure Container Apps in Central India.
PostgreSQL runs in Hyderabad (India South Central), because Container Apps is not offered there.

| Folder | Contents | Applied by |
| --- | --- | --- |
| `bootstrap/` | Resource group, state and audit storage, the two GitHub identities and their permissions | The owner, by hand |
| `envs/dev/` | Database, vault, app identities, apps, jobs, alerts and budget | The deployment workflow, after approval |
| `modules/` | Database and vault building blocks used by `envs/dev` | – |

## No stored logins

- Each app signs in to PostgreSQL and Key Vault with its own managed identity. Password login is off on the server.
- GitHub signs in to Azure with short-lived tokens. Only `main` can plan, and only the `dev` environment can deploy.
- Signing keys are created inside Key Vault and never leave it. The apps ask the vault for each signature.
- Two credentials remain, because outside providers need them: the SMTP login and the telemetry key. Both are stored only in
  Key Vault.

OpenTofu knows the names of vault items but never their values.

## First deployment

These steps create billable resources and change access.

1. **Bootstrap.** Copy `terraform.tfvars.example` to `terraform.tfvars` in `bootstrap/` and fill it in. The state storage does
   not exist yet, so temporarily move `backend.tf` aside, run `tofu init` and `tofu apply`, put the file back, then run
   `tofu init -migrate-state` with the resource group and storage account as `-backend-config` values. Azure can take a few
   minutes to activate the owner's access to the state storage.
2. **Database first.** In `envs/dev/`, apply with `-target=module.database`. This shows early whether Azure has
   capacity for the server size in Hyderabad.
3. **Everything except the apps.** Apply with `initial_images` left empty. The owner runs this step, because the deploy
   identity has no access to the audit storage that the vault's access log is connected to.
4. **Vault contents.** Give your account the "Key Vault Crypto Officer" and "Key Vault Secrets Officer" roles on the vault, and
   remove them afterwards. Then run `python3 scripts/ops/vault_setup.py generate` for the signing keys and random secrets, and
   `python3 scripts/ops/vault_setup.py` in your own terminal to paste the email login and New Relic license key. The
   `status` command shows what is missing. `otlp-headers` holds the provider's header, such as `api-key=<license key>`.
5. **Database roles.** Run `scripts/db/link-azure-identities.sql` as the database administrator, with the object IDs from
   the `database_logins` output. The administrator's own address needs a temporary firewall rule.
6. **Jobs.** Take the image addresses from the `image-digests` artifact of the latest `main` build. The three packages on GHCR must be
   public, because Azure downloads them without a login. Set only `initial_images.migrations` and apply. Set
   `allow_all_azure_to_database = true`, apply again, then start the migration job.
7. **Event key.** Start the switches job with `register-event-key` and the key's public half, then with `promote-event-key`.
8. **Apps.** Set the Host and Worker images and apply. Confirm the proxy ranges for `trusted_proxy_cidrs` on the live app.

### Narrow the database firewall afterwards

`allow_all_azure_to_database` lets every Azure customer reach the database login, though only approved identities can sign in. It is
a shortcut for Dev, because Azure reports about 180 addresses and each firewall rule takes a minute or more.
Do not use it for an environment with real customer data.

OpenTofu adds the rules one at a time, which would take about three hours. The script below adds 20 at once, directly in Azure, in
about 20 minutes. The apps can stay in use.

1. Run `python3 scripts/ops/database_firewall.py`. It reads the outbound addresses of all apps and jobs and adds those that are
   missing. If it stops, run it again.
2. Put the `container_apps_outbound_ips` line it prints in `terraform.tfvars` and apply. The plan should only import. Then delete
   `envs/dev/firewall-import.tf`.
3. Run the script again. If it adds nothing, delete the import file again, remove `allow_all_azure_to_database` and apply.
4. Update the `AZURE_DEV_TFVARS` secret.

If the apps ever lose the database after an Azure change, repeat step 1: the addresses may have changed.

### Use your own sign-in address

Do this before anyone sets up a passkey or connects a product: both depend on the address and must be set up again if it changes.

1. In DNS, add a `CNAME` record from the new name to Host's Azure address, and a `TXT` record named `asuid.<name>` with the value
   from `az containerapp show -g <group> -n ca-id-host-dev --query properties.customDomainVerificationId`.
2. Set `custom_host_name` and apply. Azure issues a free certificate, which can take several minutes.
3. Attach the certificate once. OpenTofu cannot do this for certificates that Azure issues:
   `az containerapp hostname bind -g <group> -n ca-id-host-dev --environment cae-sankrav-identity-dev --hostname <name> --certificate cert-id-host-dev`
4. Set `custom_host_name_active = true` and apply. Host then refuses its old Azure address.
5. Update the `AZURE_DEV_TFVARS` secret.

### Add Admin

Admin is the operators' console. It sleeps when nobody uses it, so the first page after a break takes longer.

1. Release or apply once, so that Admin's two Azure identities exist.
2. Run `vault_setup.py generate` again with the temporary vault roles. It adds only the missing key.
3. Run `link-azure-identities.sql` again, with `admin_oid` and `operator_auth_oid` from the `database_logins` output.
4. Set `admin_database_ready = true`, apply, and start the migration job. It creates Admin's tables.
5. Create the first two operators with `python3 scripts/ops/create_admin_users.py`, in your own terminal. You type both passwords, and it
   shows a setup key for the authenticator app. Admin stays unready until both users exist.
6. Set `initial_images.admin` from the latest `image-digests` artifact and apply. Later releases update it with the other apps.
7. Update the `AZURE_DEV_TFVARS` secret.

### Add Publisher

Publisher connects products. It always runs, and it accepts only callers with an approved certificate. The owner applies step 1,
because the deploy identity may not hand out the right to write secrets or connect the vaults to the audit storage.

1. Set `publisher_enabled = true` and apply. This creates Publisher's Azure identity and two vaults for product secrets, one read by
   Host and one by Worker. Both restart.
2. Run `link-azure-identities.sql` again, with the object IDs from the `database_logins` output, including `publisher_oid`.
3. Set `publisher_database_ready = true`, apply, and start the migration job. It gives Publisher its database access.
4. Set `initial_images.publisher` from the latest `image-digests` artifact and apply. Later releases update it with the other apps.
5. **Before any product connects,** call the `publisher_url` address with a certificate of your own and a forged
   `X-Forwarded-Client-Cert` header that holds another certificate. Publisher must see only your own.
6. Set `rehearsal_certificate` to the fingerprint of the test service's certificate and apply. See
   [Run a product's final checks](#run-a-products-final-checks).
7. Update the `AZURE_DEV_TFVARS` secret.

### Run a product's final checks

Publisher activates a product only after a report from a test against a separate copy of Identity. `scripts/rehearsal` runs that test
on your own computer, when you need it. Today it can test Garage. It needs Docker, Bun, Git, OpenSSL and a clone of the product.

Create the service's certificate once, outside this repository, and keep the key private:

```sh
mkdir -m 700 -p ~/.sankrav/rehearsal && cd ~/.sankrav/rehearsal
openssl req -x509 -newkey rsa:3072 -nodes -days 365 -subj "/CN=identity-rehearsal-dev" \
  -addext "extendedKeyUsage=clientAuth" -keyout rehearsal.key -out rehearsal.pem
chmod 600 rehearsal.key
openssl x509 -in rehearsal.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':'
```

The last line prints the fingerprint for `rehearsal_certificate`. Then, for each check:

1. Check out the Identity version that runs in Azure, without local changes. The report names both versions.
2. Start the service, with Publisher's address from the `publisher_url` output:

   ```sh
   python3 scripts/rehearsal/garage.py run --publisher https://PUBLISHER --source PATH_TO_GARAGE \
     --certificate ~/.sankrav/rehearsal/rehearsal.pem --key ~/.sankrav/rehearsal/rehearsal.key
   ```

3. When it prints "Ready", select **Run final checks** in Admin. The test takes a few minutes. A request lasts five minutes. If it ends
   first, the service asks you to select the button again and sends the results it already has.

The service sends failed checks as failed. It refuses settings that the product's own test does not cover. It removes its containers and
data afterwards; if it was interrupted, run `python3 scripts/rehearsal/garage.py stop`.

### Products receive events on public addresses

Identity sends account changes and sign-out notices to each product. By default it accepts only private network addresses. Dev has no
private network, so Worker runs with `SessionsEvents__AllowPublicReceivers`, and Publisher with `Publishing__AllowPublicReceivers`.
Identity still requires HTTPS, an address approved for that product, and the product's secret.

Leave both settings off in production, and use a private network there.

## Releases

`.github/workflows/deploy.yml` prepares a release after every tested merge to `main`: it plans infrastructure changes and lists the
new images in the run summary. Nothing changes until the `dev` environment's reviewer approves. After approval it runs the database
migration, applies the plan, switches the apps to the new images, and checks them. A failed migration leaves the apps alone.
Last, it removes the replaced copies of Host and Worker from the database, because Publisher waits for every copy listed there.
If only that step fails, the release is live, but **Run checks** in Admin keeps waiting until the step succeeds. Run it again.

**To go back,** start the workflow by hand with the number of an earlier `main` build from the last 90 days. That changes only the
images, never the database.

The workflow stays off until these exist in GitHub. Create them in this order:

1. Environment `dev`, with a required reviewer and only the `main` branch allowed.
2. Secret `AZURE_DEV_TFVARS`: the full text of `envs/dev/terraform.tfvars`. It holds no password, but it does hold personal details.
   Update it whenever the file changes, or the next plan undoes that change.
3. Variables `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, `AZURE_STATE_ACCOUNT` and `AZURE_DEPLOY_CLIENT_ID`.
4. Variable `AZURE_PLAN_CLIENT_ID`, which switches the workflow on. Set it only after the first deployment is finished.

Logs are public, so they show only counts and names. The full plan is in the `tfplans-dev` storage container for 30 days.

## Logs, traces and alerts

Host and Worker send logs, traces and metrics over OTLP to the address in `otlp_endpoint`, which is New Relic's EU region by
default. Personal data and credentials are masked before anything leaves the app. Azure stores no app logs.

**To change provider,** set `otlp_endpoint`, replace the `otlp-headers` secret and restart the apps. No code or image changes are
needed if the provider accepts OTLP over HTTP. Dashboards and alerts must be recreated there.

Azure keeps only what it alone can see:

- Restart and budget alerts, sent to `alert_email`.
- The Key Vault access log, kept for 90 days in the bootstrap's audit storage account. After the first deployment, confirm that
  the `insights-logs-auditevent` container appears there.

Job output, and errors from an app that stops before it can send logs, appear only in the live log stream. To see them, run
`az containerapp logs show --follow` or `az containerapp job logs show --follow` while the app or job runs.

Create these alerts in the provider once logs arrive:

| Service | Alert when a log message contains |
| --- | --- |
| `Sankrav.Identity.host` | `Signing key unavailable:`, `retaining non-denied`, `Skipping unreadable non-active signing key`, `retaining verified JWKS set` or `serving partial JWKS set` |
| `Sankrav.Identity.worker` | `Delivery setting refresh failed`, `Event outbox lag alert`, `Event outbox quarantine alert`, `Event delivery escalated`, `signing_key_unavailable` or `issuer_unconfigured` |

## Checks without Azure

```bash
cd infra/azure
tofu fmt -check -recursive
for root in bootstrap envs/dev; do
  tofu -chdir="$root" init -backend=false -lockfile=readonly
  tofu -chdir="$root" validate
  tofu -chdir="$root" test
done
```

After changing a provider version, refresh the lock file for every platform in use:
`tofu providers lock -platform=linux_amd64 -platform=linux_arm64 -platform=darwin_arm64`.
