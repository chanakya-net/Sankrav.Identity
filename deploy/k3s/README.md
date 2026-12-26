# Identity on the cluster

Host, Admin, Publisher and Worker run in the namespace `identity` on the k3s cluster of the
[platform](../../infra/azure/platform/README.md). Their settings are in this folder. Database, vaults and app identities are in
[`infra/azure`](../../infra/azure/README.md). The owner does every step. "Platform" is the workflow **Deploy Platform Dev** (environment
`dev-platform`), "Release" is **Release Identity on k3s** (environment `dev-k3s`). Both show what they will do and then wait for approval.

| App | Address |
|---|---|
| Host | `https://identity.sankrav.com` |
| Admin | `https://identity-admin.sankrav.com` |
| Publisher | `https://identity-publisher.sankrav.com`, only for callers with an approved certificate |
| Worker | None. It sends email, events and sign-out notices |

## Release

1. Wait until the main build of the commit is green.
2. Platform, `migration`, with the full commit ID. Do it for every release, also without a new migration: the release stops without it.
3. Release, `release`, with the same commit. It updates all four apps, but Worker only if it already runs. If an app does not start, the
   versions from before come back.

Host stops for up to a minute. Email and events wait in the database meanwhile and are sent late, not lost.

**To put an earlier version back,** do step 3 alone with its commit. The database stays as it is, so that version must fit it. GitHub
deletes the digests of a build after 90 days.

**Publisher waits for every recorded copy of Host and Worker.** If **Check and publish** in Admin keeps waiting although all apps run, start
Platform, `retire-replicas`, with the commit of the last migration. It forgets every copy outside this cluster, and fails while another
one still reports.

## Checks after a release

- Sign in to a product with an email code. Sign out in one product and see that the others follow.
- `https://identity.sankrav.com/health/ready` and `/.well-known/openid-configuration` print 200.
- `curl https://identity-publisher.sankrav.com/binding` accepts the server's certificate and then fails, because the server asks for a
  client certificate.
- New Relic shows new data from Host and Worker, and no new kind of error.
- The Platform choice `check` succeeds.

## Stop and start

- **Only one Worker may run,** because two could send a message twice. `stop-worker` removes it and waits until it is gone.
  `start-worker` needs the commit that Host runs. Before you start it, make sure that no second or restored VM runs a Worker too.
- `stop-all` stops all of Identity. Then nobody can sign in to any product. `release` brings back Host, Admin and Publisher, and
  `start-worker` brings back Worker.
- For both stops, leave the commit empty. The job **Release after approval** must have succeeded, not been skipped.

A run can end while its database job goes on. After a run that failed, was cancelled or timed out, look on the VM with
`k3s kubectl get jobs,pods -n identity-ops`. Wait until none is running, and solve what a failed one left undone, before you start another
database job or a Worker.

## Restore

Identity keeps no files on the VM, only in its database and vaults. Azure keeps the database for seven days back. After the cluster itself
was restored, follow **After a restore** in the platform's README. Once you release the restored cluster, it starts its Worker, so the old
VM must be stopped before.
