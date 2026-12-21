# Customer case verification

## Staff opens a deletion review

A global operator with `users.read`, `users.close` and `cases.read` selects the customer under **Users**.
Expand **Contacts and account closure**, choose **Open deletion review**, provide a ticket reference and confirm
with fresh MFA. Keep contact information and secrets out of the reference. The case ID follows the existing
deletion-review convention. It is sent to affected products, and access remains unchanged.

## Independent custody

Give a separate custodian global `cases.read` and `cases.attest` access. The custodian cannot be the assigned agent,
a proposer or an approver for this case. Recording an attestation prevents the same operator from later proposing
or deciding the case, even after a change in grants.

1. In **Support cases**, check the case and compare it with the external records. Choose **Record retention evidence**
   for closure or **Record identity evidence** for lost MFA. Record the UUID of each independent vault record.
   Lost MFA requires at least two verified sources. Product evidence supplements the required records.
2. The assigned agent proposes the outcome. Another operator decides it independently. Evidence received
   after the proposal requires a new review.
3. For an approved request, match each destination ID to the prior-channel record. Use the approved provider
   to send notices. After inspecting final provider events, record the unique receipt ID under **Record verified
   delivery** or **Record failed delivery**. Queue acknowledgements do not establish delivery. Identity stores
   the outcome and timestamps. The form cannot originate notices or confirm a provider event itself.
4. After all required notices are verified and product reviews are complete, select **Record independent
   authorization**. Select the previously reviewed vault record and confirm with fresh MFA. This records the
   independent permission for 48 hours. The activation window starts at least 24 hours after final notice delivery.
5. An authorized operator activates separately through the case. The applicable platform switch and all existing
   case checks remain in force. Reopen and repeat review if the authorization expires or relevant records change.

## Deployment

Provision a separate `identity_case_custody` PostgreSQL login restricted to the intended Identity database.
Apply `scripts/db/admin-workspaces.sql` followed by `scripts/db/case-custody.sql` as the schema owner.
Supply `ConnectionStrings__CaseCustodyDb` through the protected Admin service configuration. If absent,
the new mutation endpoints fail closed. Keep database credentials and original evidence out of the UI.
