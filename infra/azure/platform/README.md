# Sankrav platform

One VM in Central India that runs k3s for all Sankrav products. It has its own resource group, state, Azure identities and approval,
so an Identity release can never change it.

| Folder | Contents | Applied by |
| --- | --- | --- |
| `bootstrap/` | Resource group, state, vault, backups, public sign-in document, identities, permissions and credit budgets | The owner, by hand |
| `dev/` | Network, fixed address, VM, data disk, `acme.sankrav.com` zone and alerts | `platform.yml`, after approval |
| `dev/vm/` | Everything placed on the VM. `platform.sh` installs, starts, saves and restores the cluster | The VM, at every start |
| `cluster/` | What the platform runs in the cluster, and its safety rules | `platform.yml`, after approval |

## What is shared and what each app keeps

Retail, Garage and Messages are released from their own repositories. This repository only holds what belongs to the shared VM.

| Part | Where | Why there |
| --- | --- | --- |
| Code, image builds, settings, release script and release workflow of an app | The app's repository, in `deploy/k3s/` and `.github/workflows/` | A release needs nothing from another repository |
| `find-images.sh`: finds the images that the tested main build of a commit published | A copy in each repository | Correct a mistake in every copy. The original is `cluster/find-images.sh` |
| `github-token.sh`: signs the release in to the cluster with a token of five minutes | A copy in each repository | The same. The original is `cluster/github-token.sh` |
| VM, web routing, certificates, secrets, safety rules and backups | Here | All apps use the same ones. Two copies would overwrite each other |
| An app's web address, network rules, limits and list of secrets | Here, `cluster/products/PRODUCT.yaml` | Otherwise an app's release could give itself more rights on the VM |
| `release-lib.sh` and `prepare-release.sh`: how every product releases and rolls back | A copy in each repository | The same. The originals are in `cluster/`, with their tests |
| The command and settings that update an app's database | Here, `cluster/migrations/PRODUCT.yaml` | An app's release starts the update, but cannot choose what it runs |

So use this repository only when an app needs something new on the VM.

### Before a repository becomes private

Solve these first. Today they work because all four repositories are public:

- **Approval:** On GitHub's plans below Enterprise, only public repositories can require a reviewer for an environment. Without that rule
  the release workflows stop, so nothing is released without approval, but nothing can be released either.
- **Database checks:** `check-database` of **Deploy Platform Dev** reads the app's builds. For a private app it needs its own read access to
  that repository.
- **Images:** The VM downloads them without a login. An image package that becomes private needs a login on the VM.
- **Cost:** GitHub builds public repositories for free. Private ones have a limited number of free minutes each month.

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

**Deploy Platform Dev → vm** checks the retained disk before stopping and restores WireGuard after replacement.
Follow the [replacement checklist](wireguard/#automatic-replacement) for the required pins, manual recovery
and end-to-end checks. Initial installation and replacements outside this workflow still need manual setup.

For first creation the workflow ends when Azure has the VM. The cluster needs about ten more minutes the first time, because the whole data disk is read
once. A green workflow says nothing about the cluster, so always run:

```bash
az vm run-command invoke -g Sankrav-dev-Platform -n vm-sankrav-platform-dev --command-id RunShellScript \
  --scripts "/usr/local/sbin/platform.sh check" --query "value[0].message" -o tsv
```

`OK` means that setup finished since the VM started, the node is ready, the public keys are current and there is a fresh backup. For any
other answer, read the log with `--scripts "journalctl -u platform-setup -u k3s -n 100 --no-pager"`.

## Use the cluster

For private access follow the [Mac instructions](wireguard/). Use a temporary owner copy and override its server and TLS name before any API call.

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

Removing the role does not cancel a copy of that file. Its certificate stays valid for up to a year. Azure refuses to remove the role
while the lock `keep-vault` protects the vault, so take the lock off, remove the role, and create the same lock again at once.

## Change what runs in the cluster

Start **Deploy Platform Dev** on `main` and choose what to change. Each choice applies one folder of `cluster/` with `deploy.sh`:

| Choice | What it does |
| --- | --- |
| `services` | Installs Traefik (web traffic), cert-manager (certificates) and External Secrets (copies from Key Vault), with its limits |
| `check` | Puts up `https://platform-check.sankrav.com`, first with a test certificate and then with a real one |
| `rules` | Limits which pods may start, what they may open and which connections they may use. Then restarts the check page and tests it |
| `products` | Sets up a namespace for every file in `cluster/products/`, without its apps, and one for its work on the database. Updates their `AppRules`. Needs `rules` |

The first time, use them in this order. Before that:

1. Apply `bootstrap/` again. It gives cert-manager its own Azure identity, which can only change TXT records in `acme.sankrav.com`.
2. Add three variables to the GitHub environment `dev-platform`, not to the repository: `AZURE_PLATFORM_DNS_CLIENT_ID` (bootstrap
   output), `K3S_API_URL` (`https://ADDRESS:6443`) and `K3S_CA_CERT` (`/data/k3s/server/tls/server-ca.crt` on the VM). They are not
   secret, but whoever changes the last two decides where the workflow sends its sign-in.
   Install [WireGuard and the dev-platform peer](wireguard/) before the first cluster operation. Configure
   the tunnel variables, peer secret and inventory digest in that environment.
3. For `check`, add two records at the DNS provider: `platform-check` as `A` with the VM's address, and `_acme-challenge.platform-check`
   as `CNAME` to `platform-check.acme.sankrav.com`.

Then remember:

- **Every web address needs such a `CNAME`.** cert-manager follows it into the zone that it may change.
- **Traefik reads routes and certificates only in the namespaces `check` and `web`.** Never add a namespace that holds an app's secrets,
  because Traefik can read every secret in the namespaces it watches.
- **Each service account has rules.** The `AppRules` of a namespace list the images, secrets and volumes that it may use. Without
  `AppRules` no pod starts there. `cluster/tests/rules.sh` shows what is refused.
- **Images that we do not build are listed with their digest,** so an update changes the app and its `AppRules`.
- **Every pod carries the label `platform.sankrav.com/app`** with the name of its service account. Services and network rules choose pods
  by it, because no pod can carry another app's name.
- **If wrong rules keep pods from starting,** correct the `AppRules` and run `rules` again. The rules never apply to the platform's own
  pods, so the cluster stays reachable.
- **Deleting a file here deletes nothing in the cluster.** Remove the object with `kubectl delete` too.
- **Calls between products use the public address.** They stay on the VM, and Traefik sees all of them as coming from `10.42.0.1`. A network
  rule for such a call must name the Traefik pods on port 8443, not the public address.

### Products

Register a [dedicated WireGuard peer](wireguard/) for each protected environment and revoke it when retiring the product.

Each file in `cluster/products/` describes one product, and `cluster/product/` turns it into a namespace with limits, accounts, secrets,
network rules, web addresses and a permission for the product's own workflow. For each app the file can say:

| Setting | Meaning |
| --- | --- |
| `images` | What the app's service account may run, as in `AppRules` |
| `address`, `port` | Its web address, with a certificate, and the port on which it listens. Add both DNS records first |
| `passthrough` | The app ends the encryption itself and is the only one that may open its certificate. Its route is in `services/traefik.yaml` |
| `aliases` | More web addresses for the same app and port. They share its certificate, so all their DNS records must exist first |
| `callers` | For an app without a web address, or with `passthrough`: which apps may call it, and on which ports. They reach it as `http://APP:PORT`. An app of another product is written as `PRODUCT/APP` |
| `clusterIP` | With `callers`: a fixed address inside the cluster, from `10.43.0.2` to `10.43.0.255` and used only once. Callers that check the certificate put it with the name into their `hostAliases` |
| `calls` | The apps of other products that it calls, as `PRODUCT/APP`, and on which ports. They must list it in `callers` too |
| `internet` | The ports that it may reach on the internet. 443 includes the other products. Without this it reaches nothing |
| `secrets` | Names in the product's vault. They become a Secret with the app's name |
| `files` | It gets the folder `/data/products/PRODUCT/APP` as a volume claim with the app's name. The value says how the daily backup copies it: `live` or `export` |

With `limits.files`, such as `5Gi`, the product gets its own disk of that size. It can grow later. A smaller size is refused by the VM, and
the daily save fails until it is corrected. To remove an app with files, also delete its volume and its folder on the disk.

- `live` is for ordinary files and SQLite databases. The backup copies them while the app runs.
- `export` is for an app whose files cannot be copied while it runs, such as RabbitMQ. Before 01:45 in India it must write a complete copy
  of its data every day, then rename that folder to `backup/YYYYMMDDTHHMMSSZ` (UTC), and delete older ones. Only the newest one is backed
  up.

The product's workflow may only change its Deployments, Jobs, CronJobs and ConfigMaps. Whoever approves a release of a product can therefore
use everything that the product's ordinary apps can use, and update its database as described below, but reach no other product.

**Stop using an app** in this order. A change of `AppRules` does not stop pods that already run:

1. Remove its Deployment and Jobs, and confirm with `kubectl get pods` that none of its pods is left.
2. Remove the trust rule of its Azure identity.
3. Remove it from the product's file and run `products`.

Only then may another app use the same name.

**CPU.** The VM has four cores, and the platform's own pods reserve about 0.4. `cpuRequests` is kept free for a product, so all products
together must stay below 3.5 cores, which `cluster/tests/product.sh` checks. `cpuLimits` may add up to more, because the products are
rarely busy at the same time. Planned: Identity 0.6 and its migration 0.1, Garage 0.6, Retail 0.6, Messaging 0.45 and its
migration 0.1, RabbitMQ 0.25. That leaves about 0.6 for more products.

### Work on a database

An account that updates a database may change all of it. So it has a namespace of its own, `PRODUCT-ops`, and the product's workflow may
only start jobs there. The `AppRules` let such a job run nothing but the product's own migration image, with the settings and one of the
operations in `cluster/migrations/PRODUCT.yaml`. The workflow cannot read a job's output, change these rules, or reach the database of
another product. `cluster/tests/product.sh` shows what is refused.

What protects the database is therefore the approval of the release, and that only the main build of the product's repository can publish
its migration image.

| Operation | Started by | What it does |
|---|---|---|
| `migration` | Every release, before it changes the apps | Changes the database. The release remembers the commit, and refuses an older one later |
| `check-database` | **Deploy Platform Dev** | Only reads, with the image of the newest build. It proves that the namespace reaches the database and may sign in. The product's tables must exist already. Messages has none: its `migration` with nothing to apply proves the same |
| `retire-replicas` | **Deploy Platform Dev**. The rules allow it only while that runs, and Identity's workflow has no access meanwhile. If the run breaks off, run `products` | Identity only: forgets every recorded copy of Host and Worker outside this cluster, and fails while another copy still reports |

After a change in `cluster/migrations/`, run `products`. A product needs a main build that stores its image digests in the same way as
Identity's: an artifact `image-digests-COMMIT` with `images.tfvars.json`.

### Releases and rollbacks

Every product has a workflow with the file name `release-k3s.yml` and the same two main choices: release the newest version, and roll back
to the previous one. The ConfigMap `release` in the product's namespace holds the current and the previous version, each with the exact
settings of its apps. So a rollback needs nothing from GitHub, and it works even after GitHub deleted the build. If a run breaks off, the
record says which version may run in part, and a rollback returns to the one before it. After a newer release instead, nothing older is
saved. Each release also leaves a small artifact `release-record`, only so that the next run can show the versions before its approval.

### Release Identity here

`release-k3s.yml` changes Identity's apps on the cluster. A release leaves Worker out until **Maintenance - start Worker** has started it,
because two Workers could send messages twice. If a release fails, the versions from before come back, and an app that did not run before is
removed. Releases, checks, stops and starts are in [`deploy/k3s/README.md`](../../../deploy/k3s/README.md).

On a new cluster, do this once, in this order.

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

GitHub signs in with its own short-lived token for the audience `sankrav-dev-k3s`. The approved workflows are listed in
`dev/vm/github-authentication.yaml`: the platform's own, and `release-k3s.yml` in any repository of the owner, in its environment
`dev-k3s` or, for RabbitMQ, `dev-k3s-broker`. Signing in alone allows nothing: each user also needs a role in the cluster. A product
gets one for its own namespace from `cluster/products/`, by its repository ID, and the platform workflow gets full control from
`dev/vm/github-access.yaml`.

### Change who may sign in, without replacing the VM

k3s reads `dev/vm/github-authentication.yaml` again when the file changes on the VM. Merge the change first. Then, as the owner, with both
commits:

```bash
file=infra/azure/platform/dev/vm/github-authentication.yaml
{
  echo "before=$(git show OLD_COMMIT:$file | shasum -a 256 | cut -d' ' -f1) contents=$(git show NEW_COMMIT:$file | base64 | tr -d '\n')"
  cat infra/azure/platform/dev/change-sign-in.sh
} > /tmp/change-sign-in.sh
az vm run-command invoke --resource-group Sankrav-dev-Platform --name vm-sankrav-platform-dev --command-id RunShellScript \
  --scripts @/tmp/change-sign-in.sh --query 'value[0].message' --output tsv
```

It must end with `change-sign-in: OK`. If k3s refuses the new file, the old one comes back. Then approve one run of a workflow that could
sign in before and one of the new kind. The next `vm` run still replaces the VM, because the file is part of its setup. Until that suits
you, do not approve one.

## Good to know

- **The issuer is permanent.** `https://stsankravoidcdev.blob.core.windows.net/k3s`, without a slash at the end, goes into the trust
  rule of every app identity. Never rename or delete that storage account, and never delete its files.
- **The signing key is permanent too.** The VM stops if its key is not the published one. Only a leak changes the key, and then the
  issuer with it. See **If the join token or the owner's login leaks**.
- **Any change in `dev/vm/` replaces the VM,** including a k3s update. The address and data disk stay, and the products are down
  meanwhile. For a k3s update, change the version and checksum in `platform.sh` together.
- **Ubuntu's security updates** install daily. The VM restarts at 02:30 in India, only when an update needs it.
- **Every day at 02:00 in India** the VM saves the cluster's keys to the vault and its database to backup storage. Backups are deleted
  after 14 days even if no newer one exists, so copy the last one before leaving the VM off for longer.
- **Every day at 01:45 in India** it also saves the files of the products, encrypted, one archive for each product. The key is in the
  vault as `files-key`. The save fails unless each disk holds exactly the folders and has the size that the cluster
  lists, and it leaves older backups alone. One archive may have at most 4,900 MB after compression.
- **A product's files are on its own disk,** `/data/disks/PRODUCT.img`, mounted at `/data/products/PRODUCT`. The VM makes it within a minute
  after `products` has run, and never makes it a second time. Until its disk is there, the product's apps wait.
- **Watch Platform Dev** runs twice an hour on GitHub. It fails when an address does not answer for about a minute, a certificate has
  fewer than 10 days left, a disk is 80% full, also one of a product, a daily save is missing, a part of the platform on the VM does not
  run, or the VM has reported nothing for an hour. GitHub then emails the person who last changed its schedule. While the VM starts, it can
  fail once.
- **GitHub may skip runs,** and switches the schedule off after 60 days without any change in the repository. Azure therefore sends an
  email when the workflow has read the VM's report fewer than 12 times in a day. It sends one in the first day too, until
  the first 12 runs are done.
- **Azure's own alarms need a confirmed address.** Azure sends a code that is valid for 30 minutes. Until it is entered, no alarm arrives.
  For a new code, open the action group in the Azure portal and choose **Resend**. `verificationStatus` shows whether it is done.
- **Every morning at about 08:30 in India** Azure emails the month's costs per day and service. The emails stop on the `end_date` in
  `bootstrap/spending.tf`, at most one year ahead.
- **After every change of the alarms,** start **Watch Platform Dev** with **Fail on purpose** and make sure that the email arrives. Your
  GitHub settings must allow emails about failed workflows.

## Recover

For tunnel failures follow [independent Azure recovery](wireguard/#emergency). Keep the cluster hold in place.

Commands that start with `platform.sh` run on the VM, with `az vm run-command invoke` and the full path as above.

| Problem | What to do |
| --- | --- |
| The VM is broken | Start **Deploy Platform Dev** with **Replace the VM** ticked. The new VM continues from the data disk |
| The workflow failed after stopping the VM | Start the workflow again. If nothing is left to change, check in the portal that the data disk is attached, then `az vm start` |
| The data disk is gone | Start the workflow, which creates an empty disk, then restart the VM and follow **After a restore** |
| `k3s-credentials` is missing from the vault | `az keyvault secret recover --vault-name kv-sankrav-platform-dev --name k3s-credentials` |
| There are keys but no backup | Find a copy of a backup and upload it under its old name. To give up the cluster's contents instead, run `platform.sh start-empty` |
| The database on the data disk is missing or damaged | Follow **Set a damaged cluster aside**, then **After a restore** |
| A product's disk is missing or damaged, or its files are wrong | Follow **Restore a product's files** |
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

Some products have steps of their own before the release, because what the disks and the cluster say can be from different times. For
Messages and RabbitMQ, follow **After a restored cluster** in `deploy/k3s/README.md` of Sankrav.Messages together with these steps:

1. If the disks of the products are still on the data disk, keep them: they are newer than any backup. Follow **Restore a product's files**
   only for a product whose disk is missing or damaged. If a product has files but no backup, find out why before you go on.
2. Make sure that no other copy of an app is running, above all no Worker on an older VM.
3. Run `platform.sh release` and name every app that has `files` in `cluster/products/`, such as
   `platform.sh release broker/rabbitmq messaging/admin messaging/worker` and those of the other products. It
   starts nothing if the disks hold other folders than these, or if a product has a backup of files but no disk. If an app has really
   never kept files, leave it out. Without any such app, run it without names.
4. Wait a minute, then run `platform.sh check`. Restore and verify [WireGuard](wireguard/) before any cluster workflow. If the restored cluster is older than a product, run **Deploy Platform Dev** with
   `products`. Until then `platform-folders.service` fails, because it finds folders that the cluster does not list.

Replacing the VM with its original data disk needs no release.

### Restore a product's files

This replaces all files of one product with those of a backup. Everything that the product stored after that backup is lost.

1. If the cluster runs, stop the product's apps: `kubectl scale deployment --all --replicas=0 --namespace PRODUCT`. Wait until its pods are
   gone.
2. If the product still has a disk, run `platform.sh set-aside PRODUCT`. It refuses while an app uses the disk. The disk keeps its room as
   `/data/disks/PRODUCT.set-aside-TIME` until you delete it.
3. Run `platform.sh restore-files PRODUCT`. It takes the newest backup and makes a disk of the same size. For an older backup, add its name
   from the container `files`, such as `PRODUCT/20270101T201500Z-5Gi-VERSION.tar.gz.age`. If it fails, run it again: it removes what the
   first attempt left. If it then says that the disk exists, the first attempt had finished. If the data disk has no room for both, copy the
   disk that you set aside to another place, delete it, and run the command again.
4. For an app with `export`, such as RabbitMQ, only its export came back. Import it as that app describes, before the app starts. Rehearse
   this before the app moves here, because the platform cannot tell whether an export is complete.
5. Release the product again, which starts its apps, and check them. Then delete the disk that you set aside.

If the backup is older than one of the product's apps, that app's folder is missing. No empty one is made, because the app would start
without its data: `platform-folders.service` fails, and the product's new apps wait. If that app may really start empty, make its folder
yourself: `install -d -m 755 /data/products/PRODUCT/APP`.

To remove a product with files for good, delete its volumes in the cluster, its disk, and its backups in the container `files`. While one of
them is left, the daily save fails, because it cannot tell a removed product from a lost one.

### If the join token or the owner's login leaks

Either one gives full control of the cluster, of every secret in it, and possibly of the VM. k3s cannot cancel them, so treat the leak as
used, whatever the logs say. The cluster gets a new name, and with it new keys, secrets, backups and a new issuer. Azure has never read
keys at the new address, so a stolen key is worth nothing there. All products are down until step 9, and those with files until
step 10. The owner does every step.

Use Bash. If a command fails, stop and solve that before the next step. If you continue later, repeat the checks of steps 1 and 2 first.
Until step 6, nobody may start **Deploy Platform Dev** or approve a product release. Cancel the ones that wait for approval.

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

After the Platform, Retail and Messaging vaults exist, the owner can apply the three
`azurerm_monitor_diagnostic_setting.vault_audit` settings in the platform bootstrap root.
For an initial platform install without the product vaults, set `-var=enable_product_vault_audit=false`
for the bootstrap plan. Return to the default after creating both vaults and review the plan again.
Do not use that flag in an established deployment because it removes both product exports.
These settings export AuditEvent only to `stsankravplatformaudit`. No application gets a storage role.
The firewall allows trusted Azure services. To investigate, use an approved network path and
time-limited Blob Data Reader access to `insights-logs-auditevent`. Treat caller IPs and object names as sensitive.
Verify new events under each vault resource ID after a known operation. A setting alone does not prove delivery.
Lifecycle management expires those blobs after 30 days. Identity and Garage keep their own audit policies.
This archive is mutable. Administrators with sufficient access can delete records. Use immutable storage for evidence that requires tamper resistance.

## Remove the platform

Only when no product uses it. Deletion cannot be undone.

1. Remove the `NS` records for `acme.sankrav.com` and every product record that points to the VM.
2. Delete the `prevent_destroy` blocks in `dev/`, delete the two `keep-` locks, and run `tofu destroy` there as the owner.
3. Keep `bootstrap/` until no app identity trusts the issuer. Then remove its locks and `prevent_destroy` blocks, move its state back
   to your computer with `tofu init -migrate-state`, and destroy it. Azure keeps the deleted vault for 90 days.
