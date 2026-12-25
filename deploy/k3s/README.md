# Move Identity from Container Apps to the cluster

"Old" is Azure Container Apps, "new" is the cluster. Both use the same database, vault and addresses, so sign-ins and settings stay valid
on either side. The owner does every step. "Platform" is the workflow **Deploy Platform Dev** (environment `dev-platform`), "Release" is
**Release Identity on k3s** (environment `dev-k3s`). Both show what they will do and then wait for approval.

| Part | Expected interruption |
|---|---|
| Preparation and rehearsal | None |
| Switch: sign-in | None planned. Both sides answer while DNS changes. A new release later stops Host for up to a minute |
| Switch: email, events and sign-out notices | About 5 minutes. They wait in the database and are sent late, not lost |
| Publishing products | From the rehearsal until the end of the switch |

**The old Publisher keeps running.** Garage, Messages and Retail fetch their sign-in settings from its address whenever they start. Without
it, a restarted product could not sign anybody in. Each product changes to `https://identity-publisher.sankrav.com` when it moves to the
cluster itself. Before a product's customers move, its
new copy must have loaded its settings from the new address and signed somebody in. Stop the old Publisher only after the last one.

## Where both sides could act

| Part | What happens with two | What prevents it |
|---|---|---|
| Worker | A message can be sent twice | The new one starts only with `start-worker`, after the old one has no copy. On the way back, the other way round |
| Host | Both answer and clean up. Safe: each row is locked by one of them, as in every release on Container Apps | Only from the rehearsal until the DNS change |
| Publisher | Safe: a database lock lets one act at a time. But a publication needs a fresh sign from every recorded Host and Worker | Nobody publishes until `retire-replicas` has succeeded |
| Admin | Both work on the same data. Safe | The old one is stopped in the switch |
| Migrations | Two release workflows could change the database | `deploy.yml` is off from the preparation on |
| Old release workflow | It would start the old Worker again | The same |
| `retire-replicas` | It would forget copies that still run, if the names were wrong | The names are fixed, and it fails while any other copy still reports |
| A restored or restarted VM | It starts its Worker again, even after going back | See **Going back when the VM does not answer** |

## Commands for the old side

Run them in Bash. An error is never proof that something stopped.

```bash
group=Sankrav-dev-Identity
apps="$(az group show --name "$group" --query id --output tsv)/providers/Microsoft.App/containerApps"
old_address=$(az containerapp show --resource-group "$group" --name ca-id-host-dev --output tsv \
  --query properties.configuration.ingress.fqdn)
echo "${old_address:?}"
old() { az rest --method post --url "$apps/ca-id-$1-dev/$2?api-version=2026-07-01"; }
state() {
  az containerapp show --resource-group "$group" --name "ca-id-$1-dev" --query properties.runningStatus --output tsv
  az containerapp revision list --resource-group "$group" --name "ca-id-$1-dev" --all --query "[].[name, properties.replicas]" --output tsv
}
# Asks one side for a page of Identity, whatever DNS says. Must print 200.
answers() {
  curl -sS --output /dev/null --write-out '%{http_code}\n' \
    --connect-to "identity.sankrav.com:443:${1:?}:443" "https://identity.sankrav.com$2"
}
open_runs() {
  gh api --paginate "repos/{owner}/{repo}/actions/workflows/$1/runs?per_page=100" \
    --jq '.workflow_runs[] | select(.status != "completed") | "\(.id) \(.status)"'
}
old_jobs() {
  local job
  for job in caj-id-migrate-dev caj-id-switches-dev; do
    az containerapp job execution list --resource-group "$group" --name "$job" --output tsv \
      --query "[].[name, properties.status, properties.startTime]" || return 1
  done
}
```

`old worker stop` stops an app and `old worker start` starts it. An app is stopped when `state worker` prints `Stopped` and every revision
has 0 replicas.

A workflow run can end while its database job goes on. So after a run that failed, was cancelled or timed out, look at the job itself: with
`old_jobs`, or on the VM with `k3s kubectl get jobs,pods -n identity-ops`. Wait until none is running, and solve what a failed one left
undone, before you start another database job or a Worker.

## Preparation

1. Follow **Release Identity here** in `infra/azure/platform/README.md`. It ends with a normal release on the old side, which also lets the
   VM's address into the database, and with `check-database`, which proves that connection before anything depends on it.
2. Write down the commit that the old side runs, and the number of its main build. Everything below uses this one commit.
3. Write down the DNS record of `identity.sankrav.com`: type, target, proxy setting and time to live. If the time to live is longer than
   300 seconds, change it to 300 and wait as long as the old value.
4. Turn the old release workflow off with `gh workflow disable deploy.yml`. Cancel the runs that wait for approval, with
   `gh run cancel`, and let one that already changes something finish. Go on when `open_runs deploy.yml` succeeds and prints nothing,
   and `old_jobs` shows none that runs.
   Merges to main no longer reach the old side from now on.
5. Platform, `migration`, with the commit. The database already has these migrations. The job sets the same permissions and base data again,
   and records the commit for the release.

## Rehearsal without public traffic

Do it on the day of the switch. **From here on, nobody publishes,** because a publication waits for the new Host too. Check first that no
publication or server review is still open. If you stop during the rehearsal, follow **Going back**.

1. Release, `release`, with the commit. It starts Host, Admin and Publisher, but not Worker. It asks the new Host for its pages at the
   VM's own address, so the public DNS does not matter.
2. Sign in to a product as usual. Then add `20.207.103.206 identity.sankrav.com` to `/etc/hosts` on your computer, and restart the browser.
   You must still be signed in. Sign out, and sign in with a password, with a second factor and to one product. An email code arrives too:
   the old Worker sends it.
3. Remove the line from `/etc/hosts` and restart the browser. The new sign-in must work on the old side too.
4. Open `https://identity-admin.sankrav.com` and sign in.
5. `curl https://identity-publisher.sankrav.com/binding` must accept the server's certificate and then fail, because the server asks for a
   client certificate.

## Switch

1. `old worker stop`. Wait until `state worker` shows no replica. Email waits from here on.
2. Release, `start-worker`, with the commit. Approve it only after step 1. Email continues when it succeeds.
3. Ask for an email code and check that it arrives, and that New Relic shows new data from the new Host and Worker. If not, go back now:
   sign-in has not moved yet.
4. `answers 20.207.103.206 /health/ready` and `answers 20.207.103.206 /.well-known/openid-configuration` must both print 200. Then replace
   the `CNAME` of `identity` at the DNS provider with an `A` record for `20.207.103.206`, with 300 seconds and without the proxy.
5. Wait until `dig +short identity.sankrav.com @1.1.1.1` and `@8.8.8.8` show only the new address, and then 10 more minutes. Sign in to a
   product once more. Then `old host stop` and `old admin stop`, and check both with `state`.
6. Platform, `retire-replicas`, with the commit. After it succeeds, you may publish again.

## Checks after the switch

- Sign in to every product, with and without an email code. Sign out in one and see that the others follow.
- In Admin, use **Check and publish** on one product.
- New Relic shows no new kind of error from Host and Worker.
- The Platform choice `check` succeeds.

Keep the stopped apps until you no longer want to go back. Keep `deploy.yml` off for good: a release there would start the old Worker.
Changes in `infra/azure/envs/dev` therefore need the old apps removed from it first. While the old Publisher runs, release only commits
whose migrations it can live with.

## Going back

This works only as long as all of these are true:

- No product uses the new Publisher address yet. Otherwise move that product back first.
- The database still fits the old version.
- GitHub still has the digests of its build, which it deletes after 90 days, and the images exist.
- The old side's certificate is valid. It ends on 22 June 2027, and is renewed only while DNS leads there.

Leave out the steps for parts that you had not reached.

1. Nobody publishes. Cancel the runs of `release-k3s.yml` and `platform.yml` that wait for approval, and let one that already changes
   something finish. `open_runs` must print nothing for both, and no database job may run on either side.
2. Release, `stop-worker`. The job **Release after approval** must have succeeded, not been skipped. Then no copy is left.
3. `old worker start`, `old host start` and `old admin start`. Email continues when `state worker` prints `Running`.
4. `answers "$old_address" /health/ready` and `answers "$old_address" /.well-known/openid-configuration` must both print 200. If DNS had
   moved, put the old record back as you wrote it down. Wait until the DNS provider's own servers, `1.1.1.1` and `8.8.8.8` all show the old
   target, and then 10 more minutes. Sign in to a product once more. The old Host and Admin stay on.
5. Release, `stop-all`. Its job must have succeeded too. Then `gh variable set K3S_RELEASES --body off`.
6. `gh workflow enable deploy.yml`, then start it by hand with the build number from the preparation. It puts the same images in place and
   forgets the cluster's copies. After it succeeds, you may publish again.

Sign-in is not interrupted if the new Host still works. If it does not, sign-in is down until step 4 has reached everyone. Email is
interrupted for about 5 minutes.

### Going back when the VM does not answer

Instead of step 2, stop the VM with `az vm stop -g Sankrav-dev-Platform -n vm-sankrav-platform-dev`, and go on only when Azure shows it as
stopped. Do steps 3 and 4, but not 5 and 6. The VM would bring all four apps back when it starts. So before anybody starts, replaces or
restores it:

1. `old worker stop`, and wait until `state worker` shows no replica.
2. Start the VM. Wait until no database job runs in `identity-ops`. Release, `stop-all`. Its job must have succeeded.
3. `old worker start`. Then turn `K3S_RELEASES` off and do step 6.
