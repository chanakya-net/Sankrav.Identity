# Local maintenance in the browser

This is an Angular page for the owner of a trusted local Docker installation. It runs on temporary IPv4 loopback so the database and deployment controls can work independently of the Identity Admin process. The Admin container does not receive Docker access. Anyone able to run this launcher already needs local Docker and installation access.

## Opening the console

Use the local maintenance shortcut if installed. On a new checkout, build the web workspace once and start the maintenance launcher. The example targets the standard guided-local installation.

```sh
bun install --frozen-lockfile --ignore-scripts
bun run build
python3 -IB scripts/ops/maintenance.py
```

For the separately named `sankrav-identity` installation use `--project sankrav-identity --root` followed by the absolute private Identity directory containing `compose.env`. Use the intended local Docker context. Keep the project checkout, build output and installation directory under trusted ownership. Do not run the server on a shared computer or forward its port. Use **End session** when finished. Reopen with the launcher if the page is reloaded or its link expires.

The browser receives one private launch link. The page removes the fragment before opening the session and uses a different in-memory token. The launch window lasts 90 seconds. The session closes after 15 minutes idle or one hour. The service requires the exact loopback host and origin, accepts only fixed operations and rejects duplicate operation IDs. No passwords, private key contents, database records, command output or Docker identifiers are returned in diagnostics. Check the actual service state before repeating an interrupted operation.

## Procedures

- **Install or upgrade** builds the reviewed local checkout, starts the platform, applies migrations and grants, and initializes synthetic operators. Confirm a separate backup before upgrades. Use **Verify schema** afterwards. Do not run this against customer data.
- **Issue local server certificates** creates an owner-only kit in the private maintenance directory. Deploy each private key only on its corresponding service. Give just the downloadable public summary to the Admin operator. Use separate public and private hostnames, configure DNS and start the adapter, then follow [server approval](server-authority.md). Real hosted workloads require their platform issuer and network controls.
- **Generate a key version** stores new material under a new ID. Signing and event keys still require registration and promotion in Admin. For event signing download the public JWK. For encryption and data protection, back up existing material before **Activate a staged key**. The Host restarts. Outstanding encrypted codes may become invalid. Prior key material is retained. Key activation and secret replacement are operational actions, never automatic during a console visit.
- **Rotate a local service credential** affects only the selected non-product service. Arrange consumer cutover before replacing it. Product credentials remain publisher-owned.
- **Retire a departed replica** requires confirmation from the external serving inventory, a stale observation and an independent evidence reference. Silence alone does not establish departure.
- **Encrypted database backup** creates an encrypted logical export and integrity file under the private maintenance directory. Keep the passphrase separate. **Restore rehearsal** and **Rollback rehearsal** create isolated disposable targets, verify the database and Host/Worker key copies and clean up their own resources. A rehearsal does not restore a live installation or back up product and Admin key stores.
- **Verify audit history** uses the latest independently retained checkpoint and the same external key. Use **First audit checkpoint** only after initial history review. Preserve the result in separately managed immutable storage. **Evaluate measurements** accepts the local collector sample and thresholds described in the [operator runbook](platform-completion-runbook.md). The collector and alert delivery must run independently.
