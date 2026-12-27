# Sankrav.Identity.Contracts

Version the transport and event payloads independently. Deploy readers before writers. Negotiate
additions with strict readers and use a new version for required fields, changed meanings or
incompatible values. Agree on v2 capabilities with Identity before enabling them.

## Delivery and application

Acknowledge within ten seconds, including connection time. For back-channel logout return only a success status.
If you receive `link_required`, resolve the association without revealing candidate accounts.

Validate the whole batch before accepting it. Deduplicate by issuer and event ID. Acknowledge only
the IDs from this delivery that are durably recorded. Return compact UTF-8 JSON within 16 KiB,
including whitespace, for example `{"acknowledgedIds":["52fce003-bee3-4920-a69b-745f6b9a49c1"]}`.

Apply revocations immediately even across gaps. Keep a record of revoked sessions so older changes
cannot restore access. Reconcile missing events from snapshots before advancing the durable checkpoint
past a gap. Process repeated logout and lifecycle notices idempotently.

If application confirmation is negotiated, send a separate receipt for each event after its effects
commit. Preserve the receipt ID, event ID, position and timestamp on retry, including when Identity
is still recording delivery. A later receipt cannot cover an earlier gap.

## Review decisions

Increase the revision for each changed decision per case and product. Preserve the original revision
on retries. Once a product uses v2 review responses, keep using v2. A legacy Ready response cannot
clear an existing hold.
