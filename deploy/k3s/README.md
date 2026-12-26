# Identity on the cluster

Host, Admin, Publisher and Worker run in the namespace `identity` on the k3s cluster of the
[platform](../../infra/azure/platform/README.md). Their settings are in this folder. Database, vaults and app identities are in
[`infra/azure`](../../infra/azure/README.md). The owner does every step. "Release" is the workflow **Release Identity** (environment
`dev-k3s`), "Platform" is **Deploy Platform Dev** (environment `dev-platform`). Both show what they will do and then wait for approval.

| App | Address |
|---|---|
| Host | `https://identity.sankrav.com` |
| Admin | `https://identity-admin.sankrav.com` |
| Publisher | `https://identity-publisher.sankrav.com`, only for callers with an approved certificate |
| Worker | None. It sends email, events and sign-out notices |

## Release

1. Open **Actions**, **[Release Identity](https://github.com/chanakya-net/Sankrav.Identity/actions/workflows/release-k3s.yml)**, **Run
   workflow**. **Release newest version** is already chosen.
2. Read what runs now, what will run and what is new. Then approve.

It takes the newest build of main. If that build still runs, it waits. If the build failed, it stops. After the approval it updates the
database first, and does not touch the apps if that fails. Then it updates all four apps, but Worker only if it runs. If an app does not
start, the versions from before come back.

Host stops for up to a minute. Email and events wait in the database meanwhile and are sent late, not lost.

**To go back,** choose **Roll back to previous version** on the same page. It puts back the images and settings from before the last
release. It goes one version back, and only a new release makes another one possible.

**Every database change must also work with the version that runs when it is released,** because a rollback leaves the database as it is.
Remove a column or table only when the version that runs no longer uses it. If a release updates the database and then fails, only the
version that runs stays saved, because an older one may not fit the database any more.

**Publisher waits for every recorded copy of Host and Worker.** If **Check and publish** in Admin keeps waiting although all apps run, start
Platform, `retire-replicas`. It forgets every copy outside this cluster, and fails while another one still reports.

## Checks after a release

- Sign in to a product with an email code. Sign out in one product and see that the others follow.
- `https://identity.sankrav.com/health/ready` and `/.well-known/openid-configuration` print 200.
- `curl https://identity-publisher.sankrav.com/binding` accepts the server's certificate and then fails, because the server asks for a
  client certificate.
- New Relic shows new data from Host and Worker, and no new kind of error.
- The Platform choice `check` succeeds.

## Stop and start

- **Only one Worker may run,** because two could send a message twice. **Maintenance - stop Worker** removes it and waits until it is gone.
  **Maintenance - start Worker** starts the version that Host runs. Before that, make sure that no second or restored VM runs a Worker too.
- **Maintenance - stop everything** stops all of Identity. Then nobody can sign in to any product. **Maintenance - start again** brings back
  Host, Admin and Publisher of the version that ran last, and **Maintenance - start Worker** brings back Worker.

A run can end while its database job goes on. After a run that failed, was cancelled or timed out, look on the VM with
`k3s kubectl get jobs,pods -n identity-ops`. Wait until none is running, and solve what a failed one left undone, before you start another
database job or a Worker.

## Restore

Identity keeps no files on the VM, only in its database and vaults. Azure keeps the database for seven days back. After the cluster itself
was restored, follow **After a restore** in the platform's README. Once you release the restored cluster, it starts its Worker, so the old
VM must be stopped before.

## Kubernetes access during the WireGuard pilot

Use the usual release or rollback from main. The approved job in `dev-k3s` uses peer `10.250.64.11/32`. Keep `K3S_API_URL` public for HTTPS probes and TLS identity. Keep `K3S_CA_CERT` unchanged.
The operator registers the peer first, sets the environment secret `WG_PRIVATE_KEY` and variable `WG_SERVER_PUBLIC_KEY`,
then selects `K3S_PRIVATE_API_URL=https://10.250.64.1:6443` last. Keep both new variables at environment level only. Only Kubernetes traffic takes the tunnel.
Private releases require a main ancestor whose release script, library and token helper match the dispatch revision.
If they differ, review and build a compatible version. Rollback uses main scripts with saved settings and images.
Approve only trusted application commits. Scripts on this sudo-enabled runner could read the active peer key.
Revoke it if exposure is suspected. Verify first because a failed release login can mark history as interrupted.

Use the matching **Verify private connection** choice to check login and permissions without changing the release.
If it fails, check the peer mapping, UDP 51820, handshake and certificate. There is no automatic retry over the public route.
Only while public 6443 remains open, drain jobs, remove just the private URL and explicitly verify the public connection
from a fresh main dispatch. Never rerun a historical workflow. Follow the [platform recovery guide](https://github.com/chanakya-net/Sankrav.Identity/tree/main/infra/azure/platform/wireguard).
