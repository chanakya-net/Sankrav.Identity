# Move Identity from Container Apps to the cluster

"Old" is Azure Container Apps, "new" is the cluster. Both use the same database, vault and addresses, so sign-ins and settings stay valid
on either side. The owner does every step. "Platform" is the workflow **Deploy Platform Dev** (environment `dev-platform`), "Release" is
**Release Identity on k3s** (environment `dev-k3s`). Both show what they will do and then wait for approval.

| Part | Expected interruption |
|---|---|
| Preparation and rehearsal | None |
| Switch: sign-in | None planned. Both sides answer while DNS changes. A new release later stops Host for up to a minute |
| Switch: email, events and sign-out notices | About 5 minutes. They wait in the database and are sent late, not lost |
| Switch: publishing products | From step 1 to step 7 of the switch, about 30 minutes |

## Where both sides could act

| Part | What happens with two | What prevents it |
|---|---|---|
| Worker | A message can be sent twice | The new one starts only with `start-worker`, after the old one has no copy. On the way back, the other way round |
| Host | Both answer and clean up. Safe: each row is locked by one of them, as in every release on Container Apps | Only during the DNS change |
| Publisher | One waits for the other's database lock. A publication also waits for every recorded Host and Worker, then fails | The old one is stopped first, and nobody publishes until `retire-replicas` has succeeded |
| Admin | Both work on the same data. Safe | The old one is stopped with Publisher |
| Migrations | Two release workflows could change the database | `deploy.yml` is off from the last preparation step |
| Old release workflow | It would start the old Worker again | The same |
| `retire-replicas` | It would forget copies that still run, if the names were wrong | The names are fixed, and it fails while any other copy still reports |
| A restored or restarted VM | It starts its Worker again, even after going back | A restored one waits for `platform.sh release`. For both, first stop the old Worker |

## Commands for the old side

Run them in Bash. An error is never proof that something stopped.

```bash
group=Sankrav-dev-Identity
apps="$(az group show --name "$group" --query id --output tsv)/providers/Microsoft.App/containerApps"
old() { az rest --method post --url "$apps/ca-id-$1-dev/$2?api-version=2026-07-01"; }
state() {
  az containerapp show --resource-group "$group" --name "ca-id-$1-dev" --query properties.runningStatus --output tsv
  az containerapp revision list --resource-group "$group" --name "ca-id-$1-dev" --all --query "[].[name, properties.replicas]" --output tsv
}
old_host_answers() {
  local address
  address=$(az containerapp show --resource-group "$group" --name ca-id-host-dev --query properties.configuration.ingress.fqdn --output tsv)
  curl -sSf --connect-to "identity.sankrav.com:443:$address:443" https://identity.sankrav.com/health/ready
}
```

`old worker stop` stops an app and `old worker start` starts it. An app is stopped when `state worker` prints `Stopped` and every revision
has 0 replicas.

## Preparation

1. Follow **Release Identity here** in `infra/azure/platform/README.md`. It ends with a normal release on the old side, which also lets the
   VM's address into the database, and with `check-database`, which proves that connection before anything depends on it.
2. Write down the commit that the old side runs, and the number of its main build. Everything below uses this one commit.
3. Set the time to live of `identity.sankrav.com` at the DNS provider to 300 seconds, if it is longer.
4. Turn the old release workflow off with `gh workflow disable deploy.yml`. Then cancel its open runs:
   `gh run list --workflow deploy.yml --json databaseId,status --jq '.[] | select(.status != "completed").databaseId' | xargs -n 1 gh run cancel`.
   List them again until none is open. Merges to main no longer reach the old side from now on.
5. Platform, `migration`, with the commit. The database already has these migrations, so this only records the commit for the release.

## Rehearsal without public traffic

Do it on the day of the switch, because Publisher waits for the new Host from the moment it runs. If you stop here, follow **Going back**.

1. Release, `release`, with the commit. It starts Host, Admin and Publisher, but not Worker. It asks the new Host for its pages at the
   VM's own address, so the public DNS does not matter.
2. On your computer, add `20.207.103.206 identity.sankrav.com` to `/etc/hosts`. Sign in with a password, with a second factor and to one
   product, and sign out again. An email code arrives too: the old Worker sends it.
3. Open `https://identity-admin.sankrav.com` and sign in. Do not publish anything.
4. Call `https://identity-publisher.sankrav.com` without a certificate and with an unknown one. Both must be refused.
5. Remove the line from `/etc/hosts`.

## Switch

1. Tell the operators to stop publishing. Then `old publisher stop` and `old admin stop`.
2. `old worker stop`. Wait until `state worker` shows no replica. Email waits from here on.
3. Release, `start-worker`, with the commit. Approve it only after step 2. Email continues when it succeeds.
4. Ask for an email code and check that it arrives, and that New Relic shows new data from the new Host and Worker. If not, go back now:
   sign-in has not moved yet.
5. At the DNS provider, replace the `CNAME` of `identity` with an `A` record for `20.207.103.206`, with 300 seconds.
6. Wait at least 10 minutes. When `dig +short identity.sankrav.com @1.1.1.1` and `@8.8.8.8` show only the new address, `old host stop`
   and check it with `state host`.
7. Platform, `retire-replicas`, with the commit. After it succeeds, operators may publish again.

Products that call Publisher need its new address, `https://identity-publisher.sankrav.com`, before they publish again.

## Checks after the switch

- Sign in to every product, with and without an email code. Sign out in one and see that the others follow.
- In Admin, use **Check and publish** on one product.
- New Relic shows no new kind of error from Host and Worker.
- The Platform choice `check` succeeds.

Keep the old apps stopped, but do not delete them, until you no longer want to go back. Keep `deploy.yml` off for good: a release there
would start the old Worker. Changes in `infra/azure/envs/dev` therefore need the old apps removed from it first.

## Going back

This works while the old apps exist and the database fits their version. So until you give up going back, release only commits whose
migrations the old version can live with. The old side's certificate is valid until 22 June 2027, and is renewed only while DNS leads there.

1. Tell the operators to stop publishing.
2. Release, `stop-worker`. It succeeds only when no copy is left. If the cluster does not answer, stop the VM instead with
   `az vm stop -g Sankrav-dev-Platform -n vm-sankrav-platform-dev`, and continue only when Azure shows it as stopped. Its Worker would come
   back with the VM. So before you start the VM again, stop the old Worker, and start it again only after `stop-worker` has succeeded.
3. `old worker start`, `old host start`, `old publisher start` and `old admin start`. Email continues when `state worker` prints `Running`.
4. Check the old Host without DNS, with `old_host_answers`. If DNS had moved, put the `CNAME` of `identity` back and wait at least
   10 minutes.
5. Release, `stop-all`. Skip this while the VM is stopped.
6. `gh workflow enable deploy.yml`, then start it by hand with the build number from the preparation. It puts the same images in place and
   forgets the cluster's copies. After it succeeds, operators may publish again.

Sign-in is not interrupted if the new Host still works. If it does not, sign-in is down until step 4 has reached everyone. Email is
interrupted for about 5 minutes.
