# Guided application publishing in Admin

21 December 2026 · Release build and disposable verification

## Operator workflow

Open **Applications**. A global manager starts with **Publish your first application**. Select a server from the independently approved directory. If there are no choices, save the draft and ask the platform owner to prepare the workload identity, origin ownership and private routes. **Refresh approved servers** reloads this information without creating another draft. An existing product uses its assigned server and shared event receiver.

Save incomplete work using **Save and exit**. Reopen it under **Continue setup**. Keep the application name and reason free of credentials and personal details. The reviewer sees the frozen connection and choices, including the owner and evidence. After submission a different authorized operator must confirm each sensitive action with a fresh authenticator code. Use **Request changes** to reopen the draft or **Cancel submission** to abandon it.

**Published for testing** keeps the proposed registration out of normal use. **Applying** means the activation committed and the publishing service is waiting for evidence. Check the latest operation, receiver status and smoke result. Do not repeat activation while it is applying. Use the existing application controls for holds and immediate invitation lifetime changes. Under **Published versions**, a prior live revision can be proposed again for independent review.

## Automated evidence

- Production Angular build and web lint succeeded. The web suite passed 36 tests, including four publishing tests for lost replies, conflict recovery, operator choices, paths and invitation limits.
- The filtered .NET integration run passed 10 tests in 10.89 seconds including setup. It exercised concurrent reservations, release on discard, product scope and cross-operator isolation, strict input binding, independent review, tampered proof intent, duplicate requests, destination validation and existing history.
- The explicit Chromium test used fresh Kestrel HTTPS, a disposable PostgreSQL installation and synthetic operators. It exercised keyboard submission, 360 px dark mode and 1440 px light mode, checked for horizontal overflow on button actions, resumed a saved draft, set a seven-day invitation lifetime, submitted it, signed in separately as reviewer, approved and queued verification with fresh proof. It checked that the proposer did not see approval and that the queue reported waiting for a worker. Its synthetic directory row was test infrastructure.
- These checks cover the Admin path through the verification request. They do not establish end-to-end publication, a live product smoke result, the hosted rehearsal, a device screen reader assessment or the user's local exercise. They never use the user's Admin URL.

## Reproduce

From the repository root with development dependencies installed, run the following.

```sh
bun run lint
bun run test
bun run build
cd tests/backend/sankrav-identity/integration/Sankrav.Identity.Integration.Tests
dotnet test -c Release --filter 'FullyQualifiedName~PublishingBrowserTests|FullyQualifiedName~SetupIsolationTests|FullyQualifiedName~RegistrationVerificationTests|FullyQualifiedName~RegistryAdminPolicyTests' -- --explicit on
```
