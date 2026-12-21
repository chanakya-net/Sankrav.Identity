# Identity workflow guide

## Identity Admin and Account

Use the private [Admin console](https://localhost:8543/) with personal operator accounts. Confirm protected actions with a fresh password and authenticator code. The customer Account portal has separate sessions.

| Task | Browser workflow | Required checks |
| --- | --- | --- |
| Activate an operator invitation | **Operators** → invite, approve separately, issue each handoff code. The recipient chooses **Set up or recover an operator account** at sign-in. | Each issuer verifies the recipient. Only the recipient sets their password and authenticator. Assign privileges separately in **Roles**. [Guide](operator-enrollment.md) |
| Replace a lost operator factor | **Operators** → recovery, independent review, verified notification, two setup codes and recipient enrollment | Prior-channel delivery confirmation, a 24-hour delay and active recovery quorum. [Guide](operator-enrollment.md) |
| Open a customer deletion review | **Users** → select account → **Contacts and account closure** → **Open deletion review** | An external reference identifies the case. Customer self-service also remains available in Account. The direct close operation is disabled. |
| Case evidence, delivery and authorization | **Support cases** → open the case as an independent custodian | Record real vault evidence, provider receipts, failures and authorization. A different team handles proposal and decision. Review and activation remain separate. [Guide](case-custody.md) |
| Roll out passkeys, mandatory MFA, recovery activation or closure | **Settings** → expand the switch → request a change → another global settings manager reviews it | Both operators confirm with MFA. Supply deployment evidence, including reviewed recovery readiness for mandatory MFA. The request expires after 24 hours. Reject or cancel stale requests. No switch is turned on by deployment. |
| Change server addresses, add domains or rotate the client certificate | **Servers** → update the server → independent review | Install the new identity on the workload first. Check each origin and network address against independent records. Review affected live routes before changing DNS. [Guide](server-authority.md) |
| Verify and activate an application | **Applications** → reviewed revision → run checks, publish for testing, run final checks, activate | The wizard shows server acknowledgement, rehearsal report time and first sign-in status. The product and independent rehearsal service supply real results. Operators cannot attest success on their behalf. [Guide](publishing.md) |

The UI also covers client holds, invitation limits, customer disablement and re-enablement, withdrawal of verification, session revocation and policy, role decisions, public key registry management, event delivery timing, pause and resume, bounded replay, audit filters and export.

## Local deployment maintenance

The [maintenance page](local-maintenance.md) uses the Angular UI separately from Admin. A local deployment owner can use it while the Admin process is down. Its scope is local Docker. Do not expose it on a shared network.

| Section | Tasks |
| --- | --- |
| Deployment | Inspect the installation and stale replicas, verify schema, install or upgrade the guided stack, retire an independently confirmed departure |
| Keys and servers | Issue a local deployment kit, create signing, event, encryption or data protection keys, activate staged encryption or data protection versions, rotate local platform and test-sink credentials |
| Backup and recovery | Encrypted database export, isolated restore rehearsal and rollback rehearsal |
| Verification | Create or verify an audit checkpoint, compare a collector sample with approved alert limits |

## External responsibilities

No UI can replace proof of domain ownership, installing a runtime adapter and its certificate, actual notice delivery, independent rehearsal or a successful product sign-in. Hosted vaults, release jobs and monitoring stay in the deployment environment. The local backup holds database data. Preserve Admin key rings, product credentials, service secrets and checkpoint anchors separately. No maintenance action overwrites a live database with a backup.
