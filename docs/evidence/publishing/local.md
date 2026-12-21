# Local handoff · 21 December 2026

**Deployed locally, user test pending.** [Applications](https://localhost:8543/#/applications)
was left at **Publish your first application**. The first setup belongs to the user.
The [empty state screenshot](local-empty.png) is from the manual installation.
The [wizard preview](wizard-preview.png) is from a different installation.

The release is the working tree on `feat/guided-application-publishing` based on `5002788`.
The previous Identity containers were stopped individually. Their volumes were retained offline.
The replacement Compose project is `guided-local`. It has its own data, secrets and operator credentials.
No product scripts, imports, product discovery or shared application network attachment ran.
Docker's lifecycle event count from 17:03:01 to 17:04:07 UTC showed zero starts, stops or restarts
outside the named Identity projects. The handoff deliberately avoided listing unrelated applications
or reading their settings. There is no independent per-product configuration comparison.

The Host, Worker, publisher and Admin readiness checks passed. TLS discovery returned
`https://accounts.sankrav.test:8443`. Both global operators signed in separately with MFA.
The reviewer signed out. The operator's page showed the first-use checklist without starting a draft.

`scripts/dev/check-empty-publishing.sh local` verified the following before and after sign-in.

| Check | Result |
| --- | --- |
| Products, registered clients, OpenIddict clients, customer accounts | 0 each |
| Setups, drafts, staged clients, operations, workload directory entries, bindings | 0 each |
| Provisioning records, effective credentials, product files, scoped grants | 0 each |
| Onboarding audit, publication history, registry generation | 0 each |
| Independent operators | 2 |
| Audit records | 2 before login and 5 after |
| Host and Worker observations | 1 each |
| Idle fallback | 10 minutes |

## Deployed images

The following are local Docker image IDs, restart counts and start times in UTC.

```text
identity-admin sha256:ac95ee36e40a111676f18cadeb627a1b643a9bae843bd0607cf133f6121c5679 0 2026-12-21T17:03:21.193926832Z
identity-host sha256:c978f509a36d42dd1b983869e29dbbebb9f769759394d8e38ee528af6ccefca9 0 2026-12-21T17:03:22.795295674Z
identity-publisher sha256:37247b02a841aa5406314f085369fe599995ee8ffaa7c2e94f41ef680e4ec155 0 2026-12-21T17:03:21.191383955Z
identity-worker sha256:80a5e9fd0bfa7b1affdef41b79b0cad0f69df3d3b5a24ed31f264f06657c51ed 0 2026-12-21T17:03:26.752175978Z
```

## Antigravity review

Gemini Neon read the six specification documents and reviewed tracked and untracked changes.
The first round returned five high, four medium and three low findings.
Fixes covered private DNS and port routing, key replacement, cleanup leases, product secret readers,
delivery health, vault diagnostics, convergence, shared receiver changes, stale reviews, rejected actions,
MFA correction, documentation and removal of production-only paths left for legacy tests.
The second round cleared nine items and identified three interactions. Verification now stops before
staging a second credential set, rollback preserves current product settings and the rollout message
distinguishes missing sibling acknowledgements. The third round also checked the pooled database reader
lifetime fix. Its verdict was **No review comments**. No findings were disputed.

[Separate release checks and limitations](README.md) remain open for a connected product and hosted deployment.

## Follow-up UI deployment

After the empty handoff, the user requested changes to [Operators](operators.png) and [customer sign-in](customer-signin.png).
The initial inventory above records the handoff instant. The application registry was not reset or repopulated during
the UI update. Only Host and Admin were replaced. The database, Worker, publisher and proxy retained their container
IDs. The directory retirement endpoint returned 204 for the old Host after it stopped and aged out. That administrative
retirement adds an operational history record. Both serving observers were current after the change.

The [narrow directory](operators-360.png) keeps the permission lists expandable. The [appearance menu](appearance-360.png)
contains the existing mode and palette choices. The separate lab ran
`node src/frontend/identity-admin/tests/operator-signin-layout.mjs` from the repository root using its disposable
credentials. It checked keyboard and mouse interaction, mobile overflow down to 320 pixels, theme and palette
persistence, Kannada language selection, forgot-password navigation, permission expansion and cancellation
of both operator forms. The live update was verified in a browser by loading both pages without submitting either form.

The additional Gemini Neon review identified a redundant bottom border on the expanded appearance picker
and incomplete table semantics on an empty directory. Both were fixed and the re-review returned **No review comments**.

Updated local image IDs, restart counts and UTC start times follow.

```text
identity-admin sha256:eca41365bc512542d9ff2b3eceaceda161377ecbd1b809dd0ef4118476bdea22 0 2026-12-21T17:15:38.546882006Z
identity-host sha256:1d8b8b0c8dd7d4674de2d048abf7e1422018b5cbde046c7fcc7b06ec1e1957dd 0 2026-12-21T17:15:38.549401509Z
identity-publisher sha256:37247b02a841aa5406314f085369fe599995ee8ffaa7c2e94f41ef680e4ec155 0 2026-12-21T17:03:21.191383955Z
identity-worker sha256:80a5e9fd0bfa7b1affdef41b79b0cad0f69df3d3b5a24ed31f264f06657c51ed 0 2026-12-21T17:03:26.752175978Z
```
