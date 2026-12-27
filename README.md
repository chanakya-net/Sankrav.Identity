# Sankrav Identity

Sankrav Identity is the shared identity and sign-in service for Sankrav applications, including Retail and Garage. It gives customers one place to sign in and manage their account, and gives authorized operators a private console for administering the identity platform and connecting applications.

## What it does

- **Sign-in and account management:** OpenID Connect sign-in, registration and email verification, password recovery, and a customer account portal.
- **Account security:** Multifactor authentication, passkeys, recovery options, session management and sign-out.
- **Application integration:** Confidential application registration, invitations, account status and lifecycle events for connected products.
- **Operator administration:** Role-based access to users, applications, policies, operational settings and audit information.
- **Guided application publishing:** Draft and review an application integration, check an approved server, stage it for testing and activate it after the required checks.
- **Operations:** Database migrations, readiness checks, event delivery and tools for local maintenance and recovery.

The platform consists of .NET services backed by PostgreSQL, an Angular operator console and a customer portal hosted by Identity. The repository also contains shared .NET client libraries and contracts for integrating products.

All Sankrav products run on one VM that this repository manages. [What is shared and what each app keeps](infra/azure/platform/README.md#what-is-shared-and-what-each-app-keeps) also says what to do before a repository becomes private.

## NuGet packages for product integration

Identity provides three .NET 11 packages for applications integrating with the service:

- **`Sankrav.Identity.Contracts`** — Shared protocol models, versioned JSON schemas and conformance examples for Identity integrations.
- **`Sankrav.Identity.Client`** — A relying-party and product-service client for sign-in, token validation, status, invitations and lifecycle messages; it depends on Contracts.
- **`Sankrav.Identity.AspNetCore`** — ASP.NET Core browser and receiver integration endpoints and adapters; it depends on Client, which brings in Contracts.

The three libraries target .NET 11. Each package pins the exact version of its Identity dependencies.
The checked-in preview version is for local development. See each library README under `src/backend/shared/`
and the [independent consumer](src/samples/IdentityConsumer/README.md).

### Publish from main

1. Configure the GitHub environment `nuget-release` with a deployment branch policy allowing only `main`.
   After the current main push passes Build and Verify Identity, copy the numeric run ID from its URL.
2. On main, manually start **Release Identity Packages** with that build ID. The first release is `1.2.0`.
   Later releases increment patch by default, or minor or major when selected. Each commit can ship only once.
3. The workflow rebuilds and tests the SDK at the selected version, restores a clean sample, attests the packages,
   and reserves a draft containing the exact archives and `SHA256SUMS`. It publishes only to GitHub Packages
   under `chanakya-net`. Once the downloaded bytes match and a fresh sample builds, the draft becomes
   `packages-vX.Y.Z` at the tested SHA. No application is deployed.
4. Confirm all three packages are linked to Sankrav.Identity and public, then verify downloads using a consuming
   repository's Actions token before adopting the version. A public release alone does not establish registry access.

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

For local validation, run `bash scripts/packages/build.sh 1.2.0 artifacts/candidate` in a clean checkout and
`bash scripts/dev/verify-sdk.sh 1.2.0 artifacts/candidate`. These commands use no publication credentials.

## Run locally

For a fresh local installation, you need Docker with Compose, Python 3, Bash and OpenSSL. Run the following from the repository root:

```sh
bash scripts/dev/start-publishing.sh local
```

This builds and starts a separate `guided-local` Compose project, initializes the database and creates local certificates and operator credentials. It starts Identity and its console; it does not start or automatically connect Retail, Garage or another product.

1. Open the operator console at [https://localhost:8543](https://localhost:8543/#/applications).
2. Find the local operator ID and password in `.local-certs/guided-local/admin/login.txt`. A separate reviewer account is in `reviewer-login.txt` in the same directory.
3. Generate the operator's one-time code with `python3 scripts/dev/operator-code.py --guided`; add `--reviewer` for the reviewer account.
4. The local issuer is `https://accounts.sankrav.test:8443`. Configure local resolution for `accounts.sankrav.test` and trust the development CA in `.local-certs/guided-local/ca.pem` in your test environment. The local mail viewer is at [http://localhost:8125](http://localhost:8125).

Keep the generated credentials private. These certificates and services are for local development. The startup script also supports an isolated `lab` mode for automated testing. To stop the local services while retaining their data, run:

```sh
bash scripts/dev/start-publishing.sh local stop
```

## Use the platform

Customers sign in through a connected application and can manage their account at the Identity host's `/Account` page. Operators sign in to the private console to manage accounts and review application integrations.

To connect an application, open **Applications** in the console and create a draft. The product team must prepare its application adapter, domain and certificate evidence, and receiver endpoints. If its server is not listed, propose it under **Servers** for independent approval. A different operator reviews the application; the authorized operator can then check and publish it in one step, and activate it for testing. A fresh local installation contains no connected product or preapproved server.

After activation, Admin offers a one-time test sign-in with a temporary account. See [Test a new application](infra/azure/README.md#test-a-new-application).

## Develop and test

The .NET SDK version is pinned in [global.json](global.json). From the repository root:

```sh
dotnet build src/Sankrav.Identity.slnx -c Release
dotnet test --solution src/Sankrav.Identity.slnx -c Release
```

The integration tests use isolated PostgreSQL containers and require Docker. To install frontend dependencies and run the Angular checks, use Bun 1.4.5:

```sh
cd src/frontend
bun install --frozen-lockfile --ignore-scripts
bun run lint
bun run test
bun run build
```

Backend services and shared libraries are in `src/backend`, the console is in `src/frontend`, sample integration code is in `src/samples`, and backend tests and contract fixtures are in `src/tests`. Contributor rules are in [AGENTS.md](AGENTS.md). The `docs/` directory is maintained locally and is not included in Git checkouts; a local copy contains the detailed publishing and operations guides.

## Receiver and session safety

The Worker reads at most 16 KiB plus one overflow byte for a successful event acknowledgement. It uses status alone for logout and failed responses. Return a compact UTF-8 receipt within ten seconds including connection time. Invalid, truncated or oversized receipts leave events pending. Preserve IDs on redelivery. See the [wire examples](src/backend/shared/Sankrav.Identity.Contracts/README.md).

Both GET and POST at /connect/logout require a verified session-bound ID token hint for immediate sign-out. Otherwise a signed-in browser normally sees a confirmation page. Cancel keeps the session. Only a confirmed antiforgery-protected submission or a verified matching hint may revoke it. A client ID or callback alone never suppresses delivery. Set OidcServer__ConfirmEveryLogout=true to require confirmation even with a valid hint. Preserve Data Protection keys across Hosts and keep earlier Hosts off these endpoints.

### Local verification and rollout

1. Check each consumer's pinned SDK and receiver conformance. Test the largest batches and response timeouts before rolling Worker. Track pending work, retry latency, memory, and healthy-product delivery. If one receiver fails, isolate its deliveries and retain pending work. Do not remove the response cap.
2. Confirm browser redirects and state, then roll the guarded Host logout flow. Keep the new confirmation flow in fallback mode if seamless logout causes problems. Do not route to old logout handlers.
3. Before enabling signal enforcement, ship retry-aware consumers. During a coordinated cutover return 503 unavailable with Retry-After at ingress for both signal routes. Drain writers, stop Publisher, take a verified backup and apply the forward migration, then the Host and Publisher grants. Deploy updated binaries while fenced. Run scripts/db/reconcile-signal-budgets.sql as deployer with psql -v ON_ERROR_STOP=1. Keep the fence on during any failure. Verify every serving instance is guarded and has its allocation before reopening traffic. A binary rollback requires restoring the fence first. Keep the schema and all evidence.
4. Identity operations owns capacity. Run scripts/ops/signal-capacity.sql under identity_readonly_ops every minute. Alert on warning (70%), urgent (85%), critical (95%) or suspension. Forecast remaining days using peak daily deltas and include recovery backlog. Review each new product before activation. The schema supports 64 provisioned product slots with at most 500,000 logical decisions each. A link, protection, disconnect or review consumes one slot in its own category for an immutable receipt plus its audit and associated transition. A denial or conflict consumes one denial slot. A matching retry consumes only rate capacity. The initial limits are rehearsal values. Before release measure each category including indexes, derived mutations, WAL, vacuum, replicas and backups and approve the sum of limits times observed worst-case costs with disk headroom. They do not bound physical disk bytes or replace disk and WAL alerts.
5. On exhaustion investigate credentials, quarantine the offender if needed and alert the affected product. Keep business protection and closure pending. For a delayed disconnect, block access locally and verify central revocation with the operator. Export immutable evidence under restricted custody and verify its restore before considering retention changes. Never truncate receipts or reset counters. With reviewed disk headroom a deployer can raise individual category limits within the envelope under a recorded change. Reconcile while fenced and resume parked work with original IDs. Do not automatically expand the envelope. If capacity cannot be restored, keep the affected work suspended.
