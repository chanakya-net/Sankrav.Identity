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

The package projects currently specify version `1.1.0-preview.11`. See each package's README under `src/backend/shared/` and the `src/samples/IdentityConsumer` sample for integration details. The project version does not by itself indicate that a package has been released.

To release a version, raise it in the three projects and merge. After the build of `main` passes, start the "Release Identity Packages" workflow with the number of that build. It attaches the three packages and `SHA256SUMS` to a GitHub release named `packages-v<version>`. Products keep these files in their own repository, so no feed or login is needed. A released version is never replaced.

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
