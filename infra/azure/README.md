# Identity on Azure

OpenTofu configuration for the Dev environment. The apps run on Azure Container Apps in Central India.
PostgreSQL runs in Hyderabad (India South Central), because Container Apps is not offered there.

| Folder | Contents | Applied by |
| --- | --- | --- |
| `bootstrap/` | Resource group, state storage, the two GitHub identities and their permissions | The owner, by hand |
| `envs/dev/` | Database, vault, app identities, apps, jobs, alerts and budget | The deployment workflow, after approval |
| `modules/` | Database and vault building blocks used by `envs/dev` | – |

## No stored logins

- Each app signs in to PostgreSQL and Key Vault with its own managed identity. Password login is off on the server.
- GitHub signs in to Azure with short-lived tokens. Only `main` can plan, and only the `dev` environment can deploy.
- Signing keys are created inside Key Vault and never leave it. The apps ask the vault for each signature.
- The one remaining password is the SMTP provider's. It is stored only in Key Vault.

OpenTofu knows the names of vault items but never their values.

## First deployment

These steps create billable resources and change access.

1. **Bootstrap.** Copy `terraform.tfvars.example` to `terraform.tfvars` in `bootstrap/` and fill it in. The state storage does
   not exist yet, so temporarily move `backend.tf` aside, run `tofu init` and `tofu apply`, put the file back, then run
   `tofu init -migrate-state` with the resource group and storage account as `-backend-config` values. Azure can take a few
   minutes to activate the owner's access to the state storage.
2. **Database first.** In `envs/dev/`, apply with `-target=module.database`. This shows early whether Azure has
   capacity for the server size in Hyderabad.
3. **Everything except the apps.** Apply with `initial_images` left empty.
4. **Vault contents.** Create the signing keys as 2048-bit RSA keys and the other items as secrets. The `access` list in
   `envs/dev/main.tf` names all of them.
5. **Database roles.** Run `scripts/db/link-azure-identities.sql` as the database administrator, with the object IDs from
   the `database_logins` output. The administrator's own address needs a temporary firewall rule.
6. **Jobs.** Set only `initial_images.migrations` and apply. Add the outbound addresses Azure reports to
   `container_apps_outbound_ips`, apply again, then start the migration job.
7. **Event key.** Start the switches job with `register-event-key` and the key's public half, then with `promote-event-key`.
8. **Apps.** Set the Host and Worker images and apply. Confirm the proxy ranges for `trusted_proxy_cidrs` on the live app.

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
