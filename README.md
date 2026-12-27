# Sankrav Identity

For production work, check the [shared VM runbook](infra/azure/platform/README.md), [Azure setup](infra/azure/README.md) and [cluster release guide](deploy/k3s/README.md). Coordinate outages with all products sharing the VM.

## Run locally

Use Docker Compose, Python 3, Bash and OpenSSL. From the repository root run
`bash scripts/dev/start-publishing.sh local`. Stop with `bash scripts/dev/start-publishing.sh local stop` to retain data.

1. Resolve `accounts.sankrav.test` locally and trust `.local-certs/guided-local/ca.pem` only in the test environment.
2. Open the [operator console](https://localhost:8543/#/applications). Keep the credentials in `.local-certs/guided-local/admin/` private. Use `login.txt` for the operator and `reviewer-login.txt` for the independent reviewer.
3. Generate a code with `python3 scripts/dev/operator-code.py --guided`. Add `--reviewer` for the reviewer.
4. Start the product separately. Use the local issuer `https://accounts.sankrav.test:8443` and [mail viewer](http://localhost:8125).

## Use the platform

Before requesting approval, prepare the product adapter, domain and certificate evidence and receiver endpoints. Propose an unlisted server for independent review first. Use separate operators to submit and review the application. After activation, [test sign-in](infra/azure/README.md#test-a-new-application).

## NuGet packages for product integration

### Publish from main

Restrict the GitHub environment `nuget-release` to `main`. Pass the successful current main push run ID to **Release Identity Packages**. Check package visibility and repository association, then verify a download with a consuming repository’s Actions token before adopting the release. Test the [independent consumer](src/samples/IdentityConsumer/README.md) against the released files.

### Recover an interrupted publication

The workflow reserves the lightweight tag on the successful main commit before the first push. Only a completed
GitHub Release signals readiness. If interrupted, use **Re-run failed jobs** on the original dispatch. This keeps
the original tested artifact and version. If main has advanced since reservation, the original commit must remain
an ancestor and the tag, draft, build and checksums must match. An already finalized identical release is safe
to verify again. A fresh dispatch cannot take over a pending release.

If the original workflow itself needs repair, a rerun will still use its old code. Keep the draft and tag.
Have a maintainer review a temporary recovery workflow on current main, gated by the same `nuget-release`
environment and repository permissions. Use the corrected publisher with the following constraints.

1. Pin the original successful build, dispatch run ID, artifact ID, commit, version and draft ID. Download the
   original candidate from that run, or retrieve the three original draft assets if the run artifact has expired.
   Verify each with `gh attestation verify FILE --repo chanakya-net/Sankrav.Identity --signer-workflow chanakya-net/Sankrav.Identity/.github/workflows/packages.yml --source-ref refs/heads/main --source-digest ORIGINAL_SHA`.
2. Confirm the tag targets that ancestor, the manifest matches its digest in the draft notes and the archives match
   both the manifest and the original tested hashes. Keep the current trusted workflow SHA separate from the
   original package SHA. Do not rebuild, re-attest or execute code from the old checkout in a privileged job.
3. Publish only missing bytes, compare every registry download to the originals, and repeat the clean restore in
   a read-only job. Finalize only that draft and remove the recovery workflow. Stop on any conflict or missing
   proof. Never overwrite existing packages, tags or release assets.

## Develop and test

Follow the [contributor rules](AGENTS.md). Use the [CI build](.github/workflows/build.yml) for tool versions and checks. Integration tests need Docker. From the root run `dotnet build src/Sankrav.Identity.slnx -c Release`, then `dotnet test --solution src/Sankrav.Identity.slnx -c Release`.

## Receiver and session safety

### Local verification and rollout

- Before rolling Worker, test each consumer with maximum batches and timeouts. Monitor pending deliveries, latency and memory. Isolate failing receivers without losing pending work. Verify browser redirects and state before rolling Host. Preserve Data Protection keys across Hosts. If seamless logout fails, set `OidcServer__ConfirmEveryLogout=true`. Never route logout to earlier Hosts or handlers.
- Ship retry-aware consumers before enforcing signals. Return 503 with `Retry-After` on both signal routes, drain writers, stop Publisher and verify a backup. Apply the migration and Host and Publisher grants. Deploy behind the block. As deployer, run `scripts/db/reconcile-signal-budgets.sql` with `psql -v ON_ERROR_STOP=1`. Reopen only after every instance has enforcement and an allocation. Block traffic again before any binary rollback. Preserve schema and evidence.
- Identity operations should run `scripts/ops/signal-capacity.sql` every minute as `identity_readonly_ops`. Alert on warnings or suspension. Before activation budget for peak growth, backlog, indexes, WAL, vacuum, replicas and backups. Keep independent disk alerts.
- On exhaustion, investigate credentials and alert the product. Quarantine offenders. Keep protection and closure pending. For delayed disconnects block local access and confirm central revocation. Verify restoration of restricted evidence exports before retention changes. Never truncate receipts or reset counters. Require reviewed headroom and a recorded change to raise limits. Reconcile with traffic blocked and resume using original IDs. Leave work suspended if capacity is unavailable.
