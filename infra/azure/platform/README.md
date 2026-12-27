# Sankrav platform

## What is shared and what each app keeps

Keep the shared VM under separate state and approval so a product release cannot change another product's
access. Review routing, certificates, backups, resource limits, allowed images, secrets and migration commands
here. Products own their releases and can deploy independently. Propagate fixes to `cluster/find-images.sh`,
`github-token.sh`, `release-lib.sh` and `prepare-release.sh` to every product copy.

### Before a repository becomes private

Confirm the GitHub plan still supports required environment reviewers and budget for private runner minutes.
Grant `check-database` read access to private builds and arrange VM credentials for private images.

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

As owner, initialize the empty state because the plan identity has read access only.
Fill in `dev/terraform.tfvars` from the example. Azure requires a Linux login even though SSH is blocked.
Use this public key and discard the private half.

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

### 4. GitHub, in this order

1. Environment `dev-platform`, with a required reviewer and only the `main` branch allowed.
2. Secret `AZURE_PLATFORM_TFVARS`: the full text of `dev/terraform.tfvars`.
3. Variables `AZURE_PLATFORM_STATE_ACCOUNT` and `AZURE_PLATFORM_DEPLOY_CLIENT_ID`.
4. Variable `AZURE_PLATFORM_PLAN_CLIENT_ID`, which switches the workflow on. The client IDs are in the bootstrap output.

### 5. Create the platform

Use **Deploy Platform Dev → vm** on main. Approve only additions on first creation.
After the checks below, delegate `acme.sankrav.com` to `acme_name_servers` using NS records.

## Check after every create or replace

Follow the [replacement checklist](wireguard/README.md#automatic-replacement). Allow about ten minutes for
first startup. Verify readiness independently even after a successful Azure deployment.

```bash
az vm run-command invoke -g Sankrav-dev-Platform -n vm-sankrav-platform-dev --command-id RunShellScript \
  --scripts "/usr/local/sbin/platform.sh check" --query "value[0].message" -o tsv
```

Require `OK`. Otherwise inspect `--scripts "journalctl -u platform-setup -u k3s -n 100 --no-pager"`.

## Use the cluster

Follow the [Mac instructions](wireguard/README.md#mac). For owner operations, grant yourself temporary
access to just the owner kubeconfig secret.

```bash
vault=$(az keyvault show --name kv-sankrav-platform-dev --query id -o tsv)
az role assignment create --role "Key Vault Secrets User" --scope "$vault/secrets/k3s-owner-kubeconfig" \
  --assignee-object-id "$(az ad signed-in-user show --query id -o tsv)" --assignee-principal-type User
```

Use this temporary shell. The file grants full cluster control. Verify the CA and certified public IP
before directing the client through WireGuard.

```bash
(
  umask 077
  dir=$(mktemp -d)
  trap 'rm -rf "$dir"' EXIT
  set -e
  az keyvault secret show --vault-name kv-sankrav-platform-dev --name k3s-owner-kubeconfig --query value -o tsv > "$dir/config"
  export KUBECONFIG="$dir/config"
  kubectl config view --minify -o json | jq -e '.clusters[0].cluster | has("certificate-authority-data") and (."insecure-skip-tls-verify" != true)' >/dev/null
  cluster=$(kubectl config view --minify -o jsonpath='{.clusters[0].name}')
  ip=$(az network public-ip show --subscription "${POC_SUBSCRIPTION:?Set the POC subscription ID}" -g Sankrav-dev-Platform -n pip-sankrav-platform-dev --query ipAddress -o tsv)
  test "$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')" = "https://$ip:6443"
  kubectl config set-cluster "$cluster" --server=https://10.250.64.1:6443 --tls-server-name="$ip"
  bash
)
```

Exit the shell to delete the file. Temporarily remove `keep-vault`, revoke the role and immediately restore
the lock. Copies of the certificate can stay valid for a year even after revocation.

## Change what runs in the cluster

Before the first cluster operation, reapply `bootstrap/` for cert-manager. In the protected `dev-platform`
environment, set `AZURE_PLATFORM_DNS_CLIENT_ID` from bootstrap, `K3S_API_URL=https://ADDRESS:6443`
and `K3S_CA_CERT` from `/data/k3s/server/tls/server-ca.crt`. Restrict who can edit these variables because
they determine where credentials go. Install [WireGuard](wireguard/) and pin the peer inventory.

At the DNS provider add an A record pointing `platform-check` to the VM and a CNAME from
`_acme-challenge.platform-check` to `platform-check.acme.sankrav.com`. Repeat for every hostname and alias.
In **Deploy Platform Dev** on main, run `services`, `check`, `rules` and `products` in order.

- Keep Traefik's watched namespaces free of app secrets. It can read every secret there.
- Update third-party image digests and `AppRules` together. Fix blocked pods by correcting the rules and reapplying them.
- For cross-product calls through public hostnames, allow Traefik pods on port 8443. These calls stay on the VM
  and appear to originate from `10.42.0.1`.
- Remove retired cluster objects explicitly with `kubectl delete`. Removing files from Git leaves them running.

### Products

Register a [separate peer](wireguard/) per protected environment. Coordinate caller permissions with the
called product. Reserve each fixed cluster IP once. For certificate validation, use the corresponding name and
IP in the caller's `hostAliases`.

Plan disk growth before changing limits. Shrinking breaks daily backups. Use `live` for ordinary files and SQLite.
For RabbitMQ and other `export` apps, rehearse the import before migration. Finish the daily export before
01:45 IST, rename the complete directory to `backup/YYYYMMDDTHHMMSSZ` in UTC, then remove older exports.

When retiring an app, remove its Deployment and Jobs and verify with `kubectl get pods` that all pods have stopped.
Changing admission rules leaves existing pods running. Remove Azure trust, update the product definition and run
`products` before reusing the name. Retire its volumes and disk folder after confirming retention requirements.
Revoke the peer when retiring a product.

### Work on a database

A migration can change the entire product database. Review its image and changes before approving the release.
After editing `cluster/migrations/` run `products`. Require a trusted main build with an `image-digests-COMMIT`
artifact containing `images.tfvars.json`. Run `check-database` on existing tables. For Messages, use a migration
with nothing pending. If `retire-replicas` is interrupted, run `products` to restore normal permissions.

### Releases and rollbacks

Check the release record after any interruption. Resolve partial deployment before approving a newer release
because it may displace the last usable rollback. Keep database changes backward compatible.

### Release Identity here

For routine operations see [Release](../../../deploy/k3s/README.md#release). On a new cluster:

1. Apply `infra/azure/bootstrap/` as the owner. Put its output `cluster_secrets_client_id` into `cluster/products/identity.yaml` with a
   pull request.
2. Apply `infra/azure/envs/dev/` as the owner. It lets the VM's address (`cluster_ip_address`) into the database. No app may start here
   before that, because it would have no database.
3. Create the GitHub environment `dev-k3s`, with a required reviewer and only the `main` branch allowed. Give it `K3S_API_URL` and
   `K3S_CA_CERT` and its own [WireGuard peer and settings](wireguard/), but no Azure identity.
4. At the DNS provider, add `_acme-challenge.NAME` as `CNAME` to `NAME.acme.sankrav.com` for `identity`, `identity-admin` and
   `identity-publisher`. Add `A` records with the VM's address for all three.
5. Run `services`, `rules` and `products`.
6. Run `check-database`. If it fails, stop: a release cannot work either. Only a database that is certainly new and empty has nothing to
   check yet. There, the first release makes the tables.
7. Set the repository variable `K3S_RELEASES` to `on`.

### Change who may sign in, without replacing the VM

Merge the reviewed change first. As the owner, substitute the old and new commits below.

```bash
file=infra/azure/platform/dev/vm/github-authentication.yaml
{
  echo "before=$(git show OLD_COMMIT:$file | shasum -a 256 | cut -d' ' -f1) contents=$(git show NEW_COMMIT:$file | base64 | tr -d '\n')"
  cat infra/azure/platform/dev/change-sign-in.sh
} > /tmp/change-sign-in.sh
az vm run-command invoke --resource-group Sankrav-dev-Platform --name vm-sankrav-platform-dev --command-id RunShellScript \
  --scripts @/tmp/change-sign-in.sh --query 'value[0].message' --output tsv
```

Require `change-sign-in: OK`. Verify access for an existing workflow and a newly authorized one.
Defer the next `vm` apply until the replacement outage is acceptable.

## Good to know

- Preserve `https://stsankravoidcdev.blob.core.windows.net/k3s` exactly, without a trailing slash.
  Never rename or delete the account, issuer files or signing key. For compromise follow the incident procedure below.
- Schedule downtime for changes in `dev/vm/`. Update the k3s version and checksum together. Allow for security
  update reboots at 02:30 IST.
- Before extended shutdown, copy the last cluster backup elsewhere. It expires after 14 days even without a newer one.
  Check the 02:00 IST cluster backup and the 01:45 IST product backups. Preserve vault key `files-key`.
  If a product backup fails, check disk size, expected folders and the 4,900 MB compressed archive limit.
- Confirm Azure action group addresses within 30 minutes. Use **Resend** and check `verificationStatus` if necessary.
  Renew the cost report before `end_date` in `bootstrap/spending.tf`.
- Enable failed-workflow emails for the last editor of the watch schedule. After alert changes, run
  **Watch Platform Dev → Fail on purpose** and confirm delivery. Investigate service failures, stale reports,
  missing backups, disk pressure and certificate expiry. Recheck startup alarms once the VM is ready.
- For low watch activity, check GitHub scheduling and repository inactivity. A public repository can lose scheduled
  runs after 60 inactive days. The Azure alert can fire on day one before 12 successful reads.

## Recover

For tunnel failures follow [independent Azure recovery](wireguard/README.md#emergency). Keep the cluster hold in place.

Commands that start with `platform.sh` run on the VM, with `az vm run-command invoke` and the full path as above.

| Problem | What to do |
| --- | --- |
| The VM is broken | Start **Deploy Platform Dev** with **Replace the VM** ticked. The new VM continues from the data disk |
| The workflow failed after stopping the VM | Start the workflow again. If nothing is left to change, check in the portal that the data disk is attached, then `az vm start` |
| The data disk is gone | Start the workflow, which creates an empty disk, then restart the VM and follow **After a restore** |
| `k3s-credentials` is missing from the vault | `az keyvault secret recover --vault-name kv-sankrav-platform-dev --name k3s-credentials` |
| There are keys but no backup | Find a copy of a backup and upload it under its old name. As a last resort see [start-empty](#start-empty) |
| The database on the data disk is missing or damaged | Follow **Set a damaged cluster aside**, then **After a restore** |
| A product's disk is missing or damaged, or its files are wrong | Follow **Restore a product's files** |
| The public keys are missing but the sign-in document is there | Give yourself "Storage Blob Data Contributor" on `stsankravoidcdev`, then `az storage blob undelete --auth-mode login --account-name stsankravoidcdev --container-name k3s --name openid/v1/jwks`. Possible for 30 days |

Never delete the public sign-in files to bypass a recovery stop. They establish that the cluster already existed.

### start-empty

If no cluster backup can be recovered, accept the permanent loss of cluster contents before running
`platform.sh start-empty`. Recover product data separately.

### Set a damaged cluster aside

Keep the entire damaged directory for investigation. Moving individual files risks replaying old SQLite
changes into a restored database. Run on the VM.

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

Keep the recovery hold until product files are verified. Cluster backups exclude those files and their timestamps
can differ. Starting early can regenerate login keys or create an empty broker or ledger.

1. For Messages and RabbitMQ follow **After a restored cluster** in the Sankrav.Messages `deploy/k3s/README.md`
   alongside this guide. Keep intact product disks. [Restore missing or damaged ones](#restore-a-products-files).
   Investigate any missing file backups.
2. Confirm no old VM runs another copy of any app, especially Worker.

#### release

3. Run `platform.sh release` with every `PRODUCT/APP` that keeps files, including, for example,
`broker/rabbitmq messaging/admin messaging/worker`. Reconcile unexpected directories and missing disks first.
Omit only apps that never kept files. Use no arguments only if none did.

4. After a minute run `platform.sh check`. [Restore and verify WireGuard](wireguard/) before cluster workflows.
If the backup predates a product, run **Deploy Platform Dev → products** to reconcile its folders.
A VM replacement retaining the original healthy disk needs no release.

### Restore a product's files

**Restoring a product discards changes since the selected backup.**

1. If the cluster is running, use `kubectl scale deployment --all --replicas=0 --namespace PRODUCT`.
   Wait until all product pods are gone.
2. For an existing disk run `platform.sh set-aside PRODUCT`. Retain `/data/disks/PRODUCT.set-aside-TIME`.
   If space runs out, verify a copy elsewhere before deleting the local copy.
3. Run `platform.sh restore-files PRODUCT` for the newest archive. To select another, append its name
   from `files`, for example `PRODUCT/20270101T201500Z-5Gi-VERSION.tar.gz.age`. Retry an interrupted restore.
   If the disk already exists, check whether the previous attempt completed.
4. Import any `export` data before starting apps. If the backup predates an app, verify it can safely start
   empty before creating a missing directory with `install -d -m 755 /data/products/PRODUCT/APP`.
5. For a restored cluster complete [release](#release). Release and verify the product before deleting its old disk.

Permanent removal requires retiring the cluster volumes, product disk and `files` backups together.
Leftover copies can block daily backups. Check retention obligations first.

### If the join token or the owner's login leaks

Assume full cluster and possible VM compromise. Expect an outage across all products. The owner must
replace the issuer and credentials. Cancel pending approvals and freeze platform and product changes
through step 6. Use Bash, stop on errors and repeat steps 1 and 2 checks before resuming.

1. **Stop the VM now, without waiting for the apps, and keep it off.** Closing its port is not enough, because open connections and
   running containers would stay. The answer must be `PowerState/stopped`:

   ```bash
   vm=(--resource-group Sankrav-dev-Platform --name vm-sankrav-platform-dev)
   az vm stop "${vm[@]}" --skip-shutdown
   az vm get-instance-view "${vm[@]}" --query "instanceView.statuses[?starts_with(code, 'PowerState/')].code" -o tsv
   ```

2. **Cut the VM and the apps off from Azure.** This deletes the VM's identity and every trust rule for the old cluster, also the one of
   cert-manager. Run it in every subscription that holds product identities. It must end with `OK`. Note the identities that it prints:

   ```bash
   (
     set -euo pipefail
     issuer=https://stsankravoidcdev.blob.core.windows.net/k3s
     find_trust() {
       local identities group identity rules rule
       identities=$(az identity list --query "[].[resourceGroup, name]" -o tsv) || return 1
       [[ -n $identities ]] || return 1
       while read -r group identity; do
         rules=$(az identity federated-credential list -g "$group" --identity-name "$identity" \
           --query "[?issuer=='$issuer'].name" -o tsv < /dev/null) || return 1
         for rule in $rules; do echo "$group $identity $rule"; done
       done <<< "$identities"
     }
     az account show --query name -o tsv
     az identity delete --resource-group Sankrav-dev-Platform --name id-platform-vm-dev --subscription "POC Deployments"
     found=$(find_trust) || { echo "The trust rules could not be read."; exit 1; }
     while read -r group identity rule; do
       [[ -n $rule ]] || continue
       echo "Removing $rule from $identity"
       az identity federated-credential delete -g "$group" --identity-name "$identity" --name "$rule" --yes < /dev/null
     done <<< "$found"
     found=$(find_trust) || { echo "The trust rules could not be read."; exit 1; }
     [[ -z $found ]] || { echo "Still trusted: $found"; exit 1; }
     echo OK
   )
   ```

3. **Delete the data disk.** Whoever controlled the VM could have changed anything on it. Never restore it or an old backup of the
   cluster. The last command must fail with `ResourceNotFound`:

   ```bash
   group=Sankrav-dev-Platform
   disk_name=disk-sankrav-platform-data-dev
   az vm disk detach --resource-group "$group" --vm-name vm-sankrav-platform-dev --name "$disk_name"
   az lock delete --name keep-data-disk --resource-group "$group" --resource-type Microsoft.Compute/disks --resource-name "$disk_name"
   az disk delete --resource-group "$group" --name "$disk_name" --yes
   az disk show --resource-group "$group" --name "$disk_name"
   ```

4. **Wait until the logins that Azure already gave out have ended, then change every secret that was in the cluster.** Such a login can
   work for a day after step 2, and could read a new secret too. To go on sooner, first remove the permissions of the identities from
   step 2 on the products' vaults and databases, and check that none is left. Until the day is over, do not trust the platform's status
   report or the `acme.sankrav.com` zone. Change each secret at its provider and in the product's vault. If a product has files, always
   wait the whole day: the old VM could still change their backups and read their key.
5. **Give the cluster a new name.** In one reviewed pull request, change the default of `cluster_name` to `k3s-2` in
   `bootstrap/variables.tf` and `dev/variables.tf`, and the issuer in the tests and in each product's trust rules. `git grep` finds them:
   `git grep -n 'windows.net/k3s'`.
6. **Apply `bootstrap/` from `main`.** The locks keep the old storage and its permissions, so take them out of the state first. The plan
   must create the VM's identity and delete nothing in storage:

   ```bash
   tofu state rm azurerm_storage_container.backup azurerm_storage_container.oidc azurerm_role_assignment.vm
   tofu apply
   ```

7. **Rebuild from reviewed main under incident control.** After disk deletion, the normal replacement workflow must
   refuse a preflight against the compromised host. Use an independently approved operator plan in `dev/` with
   `-replace=azurerm_linux_virtual_machine.platform` and an empty new data disk. Keep the compromised VM stopped.
   Review all actions before applying that exact plan. Never reuse old tunnel keys or inventory. Follow the
   [first-install procedure](wireguard/) with fresh pins and peers once `platform.sh check` passes. Then compare
   the keys of the old and new cluster. They must differ:

   ```bash
   curl -sSf https://stsankravoidcdev.blob.core.windows.net/k3s/openid/v1/jwks | jq -r '.keys[].kid'
   curl -sSf https://stsankravoidcdev.blob.core.windows.net/k3s-2/openid/v1/jwks | jq -r '.keys[].kid'
   ```

8. **Tell GitHub and the products.** Put the new `/data/k3s-2/server/tls/server-ca.crt` into `K3S_CA_CERT` of every environment that uses
   it. Then apply each product's own trust rules.
9. **Fill the cluster.** Run **Deploy Platform Dev** with `services`, `check` and `rules`, and everything after them, as on the first day.
   Products with files wait until you restore them, as in the next step. The new cluster makes a new key for its own backups.
10. **Restore the products' files from before the leak.** The old VM could write over a backup without changing its name, so only the time
    that Azure recorded counts. Give yourself "Storage Blob Data Contributor" on `stsankravplatformbak` for this. Keep the apps of these
    products stopped, as in **Restore a product's files**, until you have checked the restored files and imported every export. For each
    product:

    ```bash
    files=(--auth-mode login --account-name stsankravplatformbak)
    az storage blob list "${files[@]}" --container-name files --prefix PRODUCT/ --include sd \
      --query "[].{name:name, changed:properties.lastModified, snapshot:snapshot, deleted:deleted}" -o table
    ```

    Take the newest backup without a snapshot whose `changed` is before the earliest time at which the leak can have happened. Run
    `platform.sh restore-files PRODUCT BACKUP` with its name. If all of them changed later, Azure keeps what was written over for seven
    days, as a deleted snapshot with its own `changed`. Bring a good one back under its name:

    ```bash
    az storage blob undelete "${files[@]}" --container-name files --name BACKUP
    az storage blob copy start "${files[@]}" --source-container files --source-blob BACKUP --source-snapshot SNAPSHOT \
      --destination-container files --destination-blob BACKUP
    az storage blob show "${files[@]}" --container-name files --name BACKUP --query properties.copy.status
    ```

    Wait until the last command says `success`, then restore it. If there is no backup from before the leak, stop: nothing proves that the
    files are good.

    A later restore without a name takes the newest name, which could be a changed backup. So when all products are restored, move every
    backup that you do not trust from `files` to another private container. Then run `platform.sh save-files`, and check that `files` holds
    the new backups that it names. They use the new key. Remove your permission afterwards.

From then on, read `k3s-2` wherever this file says `k3s` in a folder, secret, container or issuer. Never use a backup or secret of the old
cluster again, except such a backup of files.

## Key Vault audit records

Only for initial bootstrap before Retail and Messaging vaults exist, use `-var=enable_product_vault_audit=false`.
Reapply with the default once both exist. Using the override later removes their exports.

Verify a known operation under each vault ID in `stsankravplatformaudit/insights-logs-auditevent`. Use an
approved network and temporary Storage Blob Data Reader access. Protect caller IPs and object names.
Preserve evidence separately before the 30-day expiry. Use immutable storage for tamper resistance.

## Remove the platform

Only when no product uses it. Deletion cannot be undone.

1. Remove the `NS` records for `acme.sankrav.com` and every product record that points to the VM.
2. Delete the `prevent_destroy` blocks in `dev/`, delete the two `keep-` locks, and run `tofu destroy` there as the owner.
3. Keep `bootstrap/` until no app identity trusts the issuer. Then remove its locks and `prevent_destroy` blocks, move its state back
   to your computer with `tofu init -migrate-state`, and destroy it. Azure keeps the deleted vault for 90 days.
