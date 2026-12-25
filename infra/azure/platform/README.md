# Sankrav platform

One VM in Central India that runs k3s for all Sankrav products. It has its own resource group, state, Azure identities and approval,
so an Identity release can never change it.

| Folder | Contents | Applied by |
| --- | --- | --- |
| `bootstrap/` | Resource group, state, vault, backups, public sign-in document, identities, permissions and credit budgets | The owner, by hand |
| `dev/` | Network, fixed address, VM, data disk, `acme.sankrav.com` zone and alerts | `platform.yml`, after approval |
| `dev/vm/` | Everything placed on the VM. `platform.sh` installs, starts, saves and restores the cluster | The VM, at every start |
| `cluster/` | What the platform runs in the cluster, and its safety rules | `platform.yml`, after approval |

## Set it up once

These steps create billable resources and change access. The owner does all of them.

### 1. Check first

```bash
az account show --query name   # the subscription that holds the credit
az provider list --query "[?registrationState=='Registered'].namespace" -o tsv | sort
az storage account check-name --name stsankravplatformtf   # also stsankravplatformbak and stsankravoidcdev
az vm list-skus -l centralindia --size Standard_D4as_v6 --zone -o table
az vm list-usage -l centralindia -o table | grep -i dasv6
gh variable list
```

- Registered: `Microsoft.Compute`, `Microsoft.Consumption`, `Microsoft.Insights`, `Microsoft.KeyVault`, `Microsoft.ManagedIdentity`,
  `Microsoft.Network` and `Microsoft.Storage`. OpenTofu does not register them.
- The names are free, zone 1 has no restriction, and at least 4 cores are left.
- The GitHub variables `AZURE_TENANT_ID` and `AZURE_SUBSCRIPTION_ID` exist.

### 2. Bootstrap

Copy `terraform.tfvars.example` to `terraform.tfvars` in `bootstrap/` and fill it in. Then run there:

```bash
mv backend.tf backend.tf.aside
tofu init && tofu apply
mv backend.tf.aside backend.tf
tofu init -migrate-state -backend-config="resource_group_name=Sankrav-dev-Platform" \
  -backend-config="storage_account_name=stsankravplatformtf"
tofu plan   # must report no changes
```

Azure can take a few minutes to activate your access to the state storage. Delete the local `terraform.tfstate*` files only after
that plan reports no changes.

### 3. Create the empty state for `dev/`

The plan identity can only read, and OpenTofu writes an empty state the first time it finds none. So the owner starts it. Copy
`terraform.tfvars.example` to `terraform.tfvars` in `dev/` and fill it in. For the SSH key, use the line that this prints. Azure refuses
a Linux VM without a login, but nothing can reach SSH, so the private half is thrown away:

```bash
(
  umask 077
  dir=$(mktemp -d)
  trap 'rm -rf "$dir"' EXIT
  ssh-keygen -q -t ed25519 -N '' -C platform -f "$dir/key"
  cat "$dir/key.pub"
)
```

Then run in `dev/`:

```bash
tofu init -backend-config="resource_group_name=Sankrav-dev-Platform" -backend-config="storage_account_name=stsankravplatformtf"
tofu state list   # prints nothing
az storage blob show --auth-mode login --account-name stsankravplatformtf --container-name tfstate-dev \
  --name platform-dev.tfstate --query properties.contentLength   # above 0
```

`tofu init` creates the file and never replaces an existing one.

### 4. GitHub, in this order

1. Environment `dev-platform`, with a required reviewer and only the `main` branch allowed.
2. Secret `AZURE_PLATFORM_TFVARS`: the full text of `dev/terraform.tfvars`.
3. Variables `AZURE_PLATFORM_STATE_ACCOUNT` and `AZURE_PLATFORM_DEPLOY_CLIENT_ID`.
4. Variable `AZURE_PLATFORM_PLAN_CLIENT_ID`, which switches the workflow on. The client IDs are in the bootstrap output.

### 5. Create the platform

Start **Deploy Platform Dev** on `main`, read the plan and approve it. The first plan must only add. Then run the check below, and add
the `acme_name_servers` output as `NS` records for `acme.sankrav.com` at the DNS provider.

## Check after every create or replace

The workflow ends when Azure has the VM. The cluster needs about ten more minutes the first time, because the whole data disk is read
once. A green workflow says nothing about the cluster, so always run:

```bash
az vm run-command invoke -g Sankrav-dev-Platform -n vm-sankrav-platform-dev --command-id RunShellScript \
  --scripts "/usr/local/sbin/platform.sh check" --query "value[0].message" -o tsv
```

`OK` means that setup finished since the VM started, the node is ready, the public keys are current and there is a fresh backup. For any
other answer, read the log with `--scripts "journalctl -u platform-setup -u k3s -n 100 --no-pager"`.

## Use the cluster

Give your account the "Key Vault Secrets User" role on this one secret, and remove it afterwards:

```bash
vault=$(az keyvault show --name kv-sankrav-platform-dev --query id -o tsv)
az role assignment create --role "Key Vault Secrets User" --scope "$vault/secrets/k3s-owner-kubeconfig" \
  --assignee-object-id "$(az ad signed-in-user show --query id -o tsv)" --assignee-principal-type User
```

This opens a shell in which `kubectl` works. Leaving it deletes the file, which gives full control of the cluster:

```bash
(
  umask 077
  dir=$(mktemp -d)
  trap 'rm -rf "$dir"' EXIT
  az keyvault secret show --vault-name kv-sankrav-platform-dev --name k3s-owner-kubeconfig --query value -o tsv > "$dir/config"
  KUBECONFIG="$dir/config" bash
)
```

Removing the role does not cancel a copy of that file. Its certificate stays valid for up to a year.

## Change what runs in the cluster

Start **Deploy Platform Dev** on `main` and choose what to change. Each choice applies one folder of `cluster/` with `deploy.sh`:

| Choice | What it does |
| --- | --- |
| `services` | Installs Traefik (web traffic), cert-manager (certificates) and External Secrets (copies from Key Vault), with its limits |
| `check` | Puts up `https://platform-check.sankrav.com`, first with a test certificate and then with a real one |
| `rules` | Limits which pods may start, what they may open and which connections they may use. Then restarts the check page and tests it |

The first time, use them in this order. Before that:

1. Apply `bootstrap/` again. It gives cert-manager its own Azure identity, which can only change TXT records in `acme.sankrav.com`.
2. Add three variables to the GitHub environment `dev-platform`, not to the repository: `AZURE_PLATFORM_DNS_CLIENT_ID` (bootstrap
   output), `K3S_API_URL` (`https://ADDRESS:6443`) and `K3S_CA_CERT` (`/data/k3s/server/tls/server-ca.crt` on the VM). They are not
   secret, but whoever changes the last two decides where the workflow sends its sign-in.
3. For `check`, add two records at the DNS provider: `platform-check` as `A` with the VM's address, and `_acme-challenge.platform-check`
   as `CNAME` to `platform-check.acme.sankrav.com`.

Then remember:

- **Every web address needs such a `CNAME`.** cert-manager follows it into the zone that it may change.
- **A route is an `Ingress`** with the annotation `kubernetes.io/ingress.class: traefik`. Traefik reads routes and certificates only in
  the namespaces listed in `cluster/services/traefik.yaml`.
- **Each service account has rules.** The `AppRules` of a namespace list the images, secrets and volumes that it may use. Without
  `AppRules` no pod starts there. `cluster/tests/rules.sh` shows what is refused.
- **Images that we do not build are listed with their digest,** so an update changes the app and its `AppRules`. The same goes for each
  new version of a migration.
- **Every pod carries the label `platform.sankrav.com/app`** with the name of its service account. Services and network rules choose pods
  by it, because no pod can carry another app's name.
- **If wrong rules keep pods from starting,** correct the `AppRules` and run `rules` again. The rules never apply to the platform's own
  pods, so the cluster stays reachable.
- **Deleting a file here deletes nothing in the cluster.** Remove the object with `kubectl delete` too.
- **Calls between products use the public address.** They stay on the VM, and Traefik sees all of them as coming from `10.42.0.1`. A network
  rule for such a call must name the Traefik pods on port 8443, not the public address.

GitHub signs in with its own short-lived token for the audience `sankrav-dev-k3s`. The approved workflows are listed in
`dev/vm/github-authentication.yaml`. Signing in alone allows nothing: each user also needs a role in the cluster. The platform workflow gets
full control from `dev/vm/github-access.yaml`.

## Good to know

- **The issuer is permanent.** `https://stsankravoidcdev.blob.core.windows.net/k3s`, without a slash at the end, goes into the trust
  rule of every app identity. Never rename or delete that storage account, and never delete its files.
- **The signing key is permanent too,** unless it leaks. The VM stops if its key is not the published one. Only the steps under
  **If the join token or the owner's login leaks** change it.
- **Any change in `dev/vm/` replaces the VM,** including a k3s update. The address and data disk stay, and the products are down
  meanwhile. For a k3s update, change the version and checksum in `platform.sh` together.
- **Ubuntu's security updates** install daily. The VM restarts at 02:30 in India, only when an update needs it.
- **Every day at 02:00 in India** the VM saves the cluster's keys to the vault and its database to backup storage. Backups are deleted
  after 14 days even if no newer one exists, so copy the last one before leaving the VM off for longer.
- **Every day at 01:45 in India** the VM also encrypts the products' files in `/data/products` and uploads them. The key is in the
  vault, with the cluster's credentials. The same 14 days apply.
- **Files that change all the time:** SQLite databases are copied safely while the app runs. An app whose files cannot be copied that
  way, such as RabbitMQ, must export its own copy into a folder `backup` before 01:45. Then only that folder is backed up. For
  RabbitMQ that means `rabbitmqctl export_definitions`: users, queues and permissions, but not the waiting messages.
- **A product's files have a disk of fixed size,** which is a file in `/data/disks`, mounted at `/data/products/PRODUCT`. The VM makes it
  within a minute after `products` ran, and enlarges it when the size in the product's file grows. It never shrinks one. A product that
  fills its disk stops only itself. If a disk or folder that existed is missing, its app does not start and the watch workflow fails.
- **Watch Platform Dev** runs twice an hour on GitHub. It fails when an address does not answer for about a minute, a certificate has
  fewer than 10 days left, a disk is 80% full, a daily save is missing, a part of the platform on the VM failed, or the VM has reported
  nothing for an hour. GitHub then emails the person who last changed its schedule, if their settings allow emails about failed
  workflows. GitHub switches the schedule off after 60 days without any change in the repository.

## Recover

Commands that start with `platform.sh` run on the VM, with `az vm run-command invoke` and the full path as above.

| Problem | What to do |
| --- | --- |
| The VM is broken | Start **Deploy Platform Dev** with **Replace the VM** ticked. The new VM continues from the data disk |
| The workflow failed after stopping the VM | Start the workflow again. If nothing is left to change, check in the portal that the data disk is attached, then `az vm start` |
| The data disk is gone | Start the workflow, which creates an empty disk, then restart the VM and follow **After a restore** |
| `k3s-credentials` is missing from the vault | `az keyvault secret recover --vault-name kv-sankrav-platform-dev --name k3s-credentials` |
| There are keys but no backup | Find a copy of a backup and upload it under its old name. To give up the cluster's contents instead, run `platform.sh start-empty` |
| The database on the data disk is missing or damaged | Follow **Set a damaged cluster aside**, then **After a restore** |
| The public keys are missing but the sign-in document is there | Give yourself "Storage Blob Data Contributor" on `stsankravoidcdev`, then `az storage blob undelete --auth-mode login --account-name stsankravoidcdev --container-name k3s --name openid/v1/jwks`. Possible for 30 days |

Until the cause is gone, the VM tries again every 30 seconds and changes nothing in the vault, the backups or the public keys. Never
delete the public sign-in files to get past a stop: they are the proof that a cluster existed.

### Set a damaged cluster aside

A new database must never meet files of the old one, because SQLite would replay the old changes into it. The VM therefore recovers only
when `/data/k3s` is gone. Move the whole folder, never single files. It stays on the disk in case you need it. Run this on the VM:

```bash
systemctl stop platform-save.timer platform-save.service platform-setup.service k3s.service
if systemctl is-active platform-setup.service platform-save.service k3s.service || pgrep -x k3s-server; then
  echo "Something still runs. Nothing was moved."
else
  mv /data/k3s "/data/k3s.damaged-$(date -u +%Y%m%dT%H%M%SZ)"
fi
```

Then restart the VM.

### After a restore

A backup holds the cluster's database, not the files that apps keep on the data disk. If apps started without those files, they would
create new login keys, an empty message broker or an empty ledger, and send messages based on them. A restored cluster therefore waits,
through restarts too, and saves nothing until you release it:

1. Run `platform.sh restore-files`. It brings back the newest backup of the products' files and lists their folders.
2. Make sure that no other copy of an app is running.
3. Run `platform.sh release`, wait a minute, then run `platform.sh check`.

While no product keeps files there is nothing to restore, so go straight to step 3. Replacing the VM with its original data disk needs no
release.

If only a product's files are lost or wrong, `platform.sh restore-files BACKUP` puts a copy next to the live folder and changes nothing
else. Leave out `BACKUP` for the newest one. Stop the app before you move files into its folder, then delete the copy. If the product's
whole disk is gone, first stop its apps and run `kubectl annotate persistentvolume PRODUCT-APP platform.sankrav.com/made-` for each of its
volumes. The VM then makes an empty disk within a minute.

### If the join token or the owner's login leaks

Either one gives full control of the cluster and of every secret in it. Neither can be cancelled, so the cluster gets new keys on a new
VM. All products are down meanwhile.

1. **Close the door.** This stops every use from outside, GitHub's too, and the products keep running:

   ```bash
   az network nsg rule update --resource-group Sankrav-dev-Platform --nsg-name nsg-sankrav-platform-dev \
     --name web-and-cluster-api --destination-port-ranges 80 443
   ```

2. **See who used the owner's login.** On the VM, this counts the addresses it came from. Only the VM and you should appear. The records
   go back about 300 MB, or to the VM's last replacement:

   ```bash
   jq -r 'select(.user.username == "system:admin") | .sourceIPs[0]' /var/log/k3s-audit*.log | sort | uniq -c
   ```

   The use of the join token is not recorded, so treat it as used.
3. **Give up the keys.** Run `platform.sh replace-keys` on the VM. The old cluster stays in `/data/k3s.leaked-TIME`, and the products' files
   stay where they are. This VM will not start a cluster again.
4. **Replace the VM.** Start **Deploy Platform Dev** with **Replace the VM** ticked. It opens port 6443 again. Wait for `platform.sh check`.
5. **Tell GitHub.** Put the new `/data/k3s/server/tls/server-ca.crt` into `K3S_CA_CERT` of every environment that uses it.
6. **Fill the cluster.** Run **Deploy Platform Dev** with `services`, `check`, `rules`, `products` and `migration`,
   then each product's release.
7. **Change every secret that was in the cluster,** in each product's vault and at its provider. New cluster keys do not protect the old
   ones. If step 2 shows a stranger, also restore the products' files from before that day.
8. Delete `/data/k3s.leaked-TIME` and `/data/k3s-audit*.log` when you no longer need them, and give your account no access to the old
   `k3s-credentials` versions. Never restore a cluster backup from before the leak.

Azure reads the new public keys by itself. How long it still accepts the old one is not documented, so for a leak that was used, also
remove the products' trust rules in Azure for a day.

## Remove the platform

Only when no product uses it. Deletion cannot be undone.

1. Remove the `NS` records for `acme.sankrav.com` and every product record that points to the VM.
2. Delete the `prevent_destroy` blocks in `dev/`, delete the two `keep-` locks, and run `tofu destroy` there as the owner.
3. Keep `bootstrap/` until no app identity trusts the issuer. Then remove its locks and `prevent_destroy` blocks, move its state back
   to your computer with `tofu init -migrate-state`, and destroy it. Azure keeps the deleted vault for 90 days.
