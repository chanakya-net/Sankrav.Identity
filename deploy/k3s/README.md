# Identity on the cluster

For first installation, follow the [Azure setup](../../infra/azure/README.md#first-deployment).

## Release

Review the target commit and settings in [Release Identity](https://github.com/chanakya-net/Sankrav.Identity/actions/workflows/release-k3s.yml)
before approval. Allow up to a minute of sign-in downtime and delayed email and events.

Keep migrations compatible with the running app. **Roll back to previous version** restores one version of
images and settings and leaves the database unchanged. After a failed migration or rollout, check the saved
version and database before attempting a rollback.

If **Check and publish** stalls, check for old Host or Worker replicas. Stop any still reporting before using
**Deploy Platform Dev → retire-replicas** to forget copies outside the cluster.

## Checks after a release

- Sign in with an email code. Confirm signing out of one product signs you out of the others.
- Expect HTTP 200 from `https://identity.sankrav.com/health/ready` and `/.well-known/openid-configuration`.
- Run `curl https://identity-publisher.sankrav.com/binding` without a client certificate. Server certificate
  validation must succeed and client authentication must fail.
- Confirm fresh Host and Worker data in New Relic, no new errors and a successful platform `check`.

## Stop and start

**Run only one Worker.** Check older and restored VMs too. Two Workers can duplicate deliveries.
After a failed, cancelled or timed-out run, check `k3s kubectl get jobs,pods -n identity-ops` on the VM.
Wait for active jobs and resolve failed work before another database job or Worker start.

**Maintenance - stop everything** blocks sign-in across products. Resume with **Maintenance - start again**,
check readiness, then **Maintenance - start Worker**.

## Restore

Check PostgreSQL's seven-day restore window and vault availability. Stop the old VM before releasing a restored
cluster because Worker may start immediately. Follow [After a restore](../../infra/azure/platform/README.md#after-a-restore).

## Private Kubernetes access

Use [peer 11 and its environment settings](../../infra/azure/platform/wireguard/README.md#peers-and-release-switch)
for `dev-k3s`. Verify the peer before approval. A failed login can mark release history as interrupted.

Approve only reviewed main builds. Runner scripts can read the peer key. Revoke it on suspected exposure.
If the release script, library or token helper differs from the dispatch revision, review and build a compatible
version. Never rerun a historical workflow. On connection failure pause releases and check the peer mapping,
UDP 51820, handshake and certificate. Follow the [recovery guide](../../infra/azure/platform/wireguard/README.md#emergency).
