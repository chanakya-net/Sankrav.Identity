# Operator enrollment and authenticator recovery

Use **Operators** in Identity Admin. Each person signs in from their own browser profile.
A customer account cannot approve an operator. Two current global operators must be available.
Use the private management origin for the entire flow.

## Invite and activate

1. An operator with invitation access enters the new operator ID and an opaque delivery reference,
   verifies the intended recipient and submits the invitation with fresh MFA.
2. A different operator with role approval access checks the request and approves it. The invitation
   must still be active and within the 24-hour window.
3. The requester and reviewer each refresh **Operators** and select **Issue setup code** on that
   invitation. Each checks the intended recipient against an independent record, enters the reference,
   confirms with MFA and sends only their own code privately to that person. Do not pass both codes
   through one intermediary. Each code is shown once and valid for 15 minutes. Reissuing replaces that
   issuer's previous code. The console never displays another operator's code.
4. From the signed-out operator sign-in screen, the recipient selects **Set up or recover an operator
   account**, enters their operator ID and both private codes, then selects **Set up authenticator**.
   A valid pair is consumed immediately. Within 10 minutes, add the displayed time-based key to an
   authenticator, choose a personal password and verify the new code. Avoid saving screenshots.
   Closing the page or allowing the setup to expire requires a fresh pair.
5. Wait for the next authenticator code to sign in. New operators have no permissions until separate
   proposal and approval under **Roles**. No administrator sets the recipient’s password or sees the key.

## Replace lost factors

Use **Operators** to request recovery with an incident reference. A separate reviewer confirms recovery.
Neither operator can be the affected person. Approval freezes existing access and requires two eligible
recovery administrators to remain active. If only two exist, arrange independent recovery coverage first.

The requester ensures the prior-channel notice reaches the account owner and selects **Record verified
notification** with the unique delivery receipt reference. A queued or sent status alone cannot establish
delivery. Wait 24 hours from recorded delivery and refresh. Within seven days of approval both operators
issue fresh codes as above. The recipient sets a new password and verifies their new authenticator.
Replacement restores prior permissions, invalidates old factors and revokes prior sessions.
Cancellation leaves access frozen. Changed authority, an expired review or a failed identification check
requires a new request. External delivery and proof of identity stay with the authorized custodians.

## Deployment

After applying the Admin schema, use a separate non-owner PostgreSQL login named `identity_enrollment`
with database connection rights. Apply [enrollment.sql](../scripts/db/enrollment.sql) as the deployment
owner. Configure `ConnectionStrings__OperatorEnrollmentDb` only on the private console and ensure its
operator-specific data-protection key ring is shared securely across replicas. Without the connection
the setup UI and mutation endpoints remain disabled. Keep the ordinary runtime login separate.

Only handoff digests, opaque references, timestamps and operation metadata are stored during setup.
An expiring protected ticket binds both issuances and the new authenticator key to one enrollment.
Do not record request bodies, response bodies or authenticator material. Use the audit events to reconcile
an uncertain outcome. Replaying an issuance does not redisplay its code.
