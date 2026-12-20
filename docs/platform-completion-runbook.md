# Identity platform completion operator runbook

This is a candidate for isolated testing. Keep customer recovery, closure, managed client activation, mandatory MFA
and passkey rollout off until the corresponding approval and evidence gates in
[operational readiness](Identity%20Platform%20Completion/09-rollout-and-operational-readiness.md) are met.
No production approvals are recorded here. Use the same immutable source and package versions on every replica.

## Provision and rollback

1. Back up PostgreSQL and the independent Host, Worker and Admin key stores. Validate the intended environment,
   database, issuer, operator origin, private ingress, trusted proxy addresses and authenticated deployment identity.
   Use restricted secret mounts. Do not redirect credentials or rendered operator SQL to logs.
2. Apply the provider deployment through `Sankrav.Identity.Migrations deploy`. The seven additional provider migrations
   are RegistrationOwnership, Casework, ApplicationReceipts, PasskeyPilot, FactorRecovery, MfaEnrollmentInvariant
   and RegistrationServiceAdmission. Set the expected
   migration to `20261220170000_RegistrationServiceAdmission`. Instances used during pre-release development must be rebuilt
   from scratch if they ran an earlier draft of these migrations. Preserve real data by preparing a separately
   reviewed forward repair before upgrading any such persistent instance.
3. Provision the two DB logins using `scripts/db/bootstrap-admin-roles.sql` as a database administrator with
   IDENTITY_ADMIN_RUNTIME_PASSWORD and IDENTITY_OPERATOR_AUTH_PASSWORD injected from separate secrets.
   As identity_deployer apply `scripts/db/admin.sql` then `scripts/db/admin-workspaces.sql` using
   `psql -X -v ON_ERROR_STOP=1`. Resolve any legacy schema mismatch and ambiguous principal names before adoption.
   A prior configuration credential must never be imported into a hosted deployment.
4. Review the two named recovery administrators and the grant diff. Supply distinct independently enrolled
   protected operator records to `scripts/db/bootstrap-operator-pair.py`. Use the exact environment and
   database name. Keep shell tracing off and enable pipefail. The scripts accept protected JSON on stdin
   and render transaction-scoped SQL for a private pipe to psql. They cannot authorize a customer.
5. Set ConnectionStrings__IdentityDb and ConnectionStrings__OperatorAuthenticationDb on the private Admin host.
   Provide an operator-only shared directory and encryption certificate via OperatorDataProtection__SharedDirectory
   and OperatorDataProtection__CertificateThumbprint. Deny public ingress. Verify TLS, shared key readability,
   /health/ready and independent logins on both replicas. Test cookie rotation, invalidation and session timeout.
6. Keep the parallel API and schema additions when rolling application code back. Freeze affected writes first.
   Never restore old grants, revoked keys, previous sessions or less restrictive policy by database rollback.
   Keep event and logout delivery, authenticated status and reconciliation running. A failed policy or registry
   change requires a newly reviewed generation. A retired client identifier remains reserved.

For operator loss of MFA, obtain independent approval in the private console. Use
`scripts/db/operator-recovery.py <environment> notice` with the verified prior-channel receipt, then
`activate` with independently enrolled replacement material only after the enforced delay. A cancelled
approved request keeps the principal frozen. Re-request under current authority. Use
`scripts/db/activate-operator-invitation.py` only after invitation review and proof of enrollment.
A bootstrap mismatch is an incident. Never replace the pair by rerunning bootstrap.

## Managed registrations and admission

Use RegistrationDestinations under the exact environment and product. Specify Owner, Origins, EventEndpoint,
BackchannelLogoutEndpoint and CodeRedemptionReferences. Supply names and authorized references only.
The deployment principal owns verification and publication. Use the migration CLI in this order.

- Run `adopt-client <client-id>` for a reviewed, matching, existing confidential web registration.
  Submit new or changed destinations as drafts. Have a different authorized operator approve the unchanged version.
- Run `verify-client-draft <id> <manifest-file> <evidence-reference>`. The protected, independently reviewed
  manifest contains Product, Environment, Owner, Destinations, ApprovedAddresses and CodeReferences.
  Independently verify domain ownership and the actual callback, event and logout integrations before supplying
  the evidence reference. A successful DNS, TLS and HEAD probe alone cannot establish endpoint ownership.
  Use the registration Host and Worker vault URIs for separate purpose checks.
- Run `publish-client-draft <id> <verified-sha256>` for the exact digest. Confirm the registration is disabled.
  Test through a controlled deployment, then run `activate-client-revision <client-id> <revision> <evidence-reference>`.
  Confirm denied old credentials on every replica. Never use an emergency hold to disable revocation delivery.
  For rollback submit the previous known-good revision as a new draft and repeat review and verification.
- Keep global customer MFA off until setup, reviewed recovery and incident coverage are operational.
  Admission reads consult current policy. Session lifetime uses the strictest generation that applied to the session.
  Other deployment-controlled settings still require a coordinated rollout and a separate regression test.

## Customer evidence and delivery

The deployment custodian uses [case-attestation.sql](../scripts/db/case-attestation.sql) from a locked-down
psql session. The ordinary Admin role cannot write evidence, authorization or delivery receipts. Confirm the
selected connection with `SELECT current_database(), session_user, current_user` and check the trusted
environment independently. Use a personally attributable deployment login with `SET ROLE identity_deployer`
or correlate the deployment job with its independent authorization record. The environment parameter labels
the audit record. It cannot authenticate the server. Keep all original evidence in the restricted vault.

1. Record a verified, opaque evidence UUID for the current case version with operation `retention` for
   closure or `identity` for lost-factor review. The latter requires at least two independent verified sources.
   Additional product evidence may use `product`. Never accept a recycled phone, invoice or manager statement alone.
   The assigned agent and independent approver must review the same evidence. A change requires another review.
2. After approval, list the required prior-channel notice rows for the approved proposal version, which is
   the current case version minus one. Match case, destination UUID, purpose and contact revision.
   **Delivery is manual.** A restricted custodian must send each notice through an approved provider and
   inspect final provider events. A submission, queue entry or transport acknowledgement is insufficient.
   Record each failure with `failed`. Record `delivered` only after verified delivery, using its unique vault
   receipt UUID and the destination UUID. The database timestamps the observation. Do not backdate it.
3. Record `authorize` **after every required notice has verified delivery**, preferably near the end
   of the 24-hour wait. Supply the previously reviewed retention or identity evidence UUID. The independent
   authorization lasts 48 hours and cannot be silently extended. Use the current case version throughout.
4. Activation requires at least 24 hours from the last required observation, current grants and security revision,
   no new hold or dependency and the appropriate deployment switch. If authority expires, a contact changes,
   evidence is disputed or a dependency changes, reopen and repeat review, notices and authorization.
   An expired or stale recovery marker requires a new request and independent review. Never clear MFA to resolve it.
5. Closure ends access. No field disposal is authorized by this command. Keep financial records and retained
   identifiers protected until a separately approved retention policy and deletion procedure exist.

Example using a preselected restricted connection, shell variables for non-secret opaque identifiers and the current version.

```sh
psql -X -v ON_ERROR_STOP=1 -v database="$EXPECTED_DATABASE" -v environment="$DEPLOYMENT_ENV" \
  -v case="$CASE_ID" -v version="$CASE_VERSION" -v operation=delivered \
  -v destination="$CONTACT_ID" -v reference="$PROVIDER_RECEIPT_REF" -f scripts/db/case-attestation.sql
```

A nonzero result requires rechecking the actual case and evidence. Never issue a new receipt to hide an ambiguous result.

## Checkpoints, monitoring and restore

Run `scripts/ops/audit_checkpoint.py` outside Identity with a read-only PG service, a separately protected
random key file of at least 32 bytes, and an independently administered append-only checkpoint store.
Bootstrap once from reviewed history. The legacy count identifies records with no contemporaneous operator binding.
Verify every previous checkpoint before accepting the next one. Ensure the management service supplies the
latest checkpoint, since a local file alone cannot protect against rollback. Require a successful exit before
publishing output. Do not allow the verifier to overwrite a trusted anchor on failure.

```sh
python3 scripts/ops/audit_checkpoint.py --environment "$DEPLOYMENT_ENV" --key-file "$CHECKPOINT_KEY" \
  --previous "$LATEST_IMMUTABLE_COPY" > "$NEW_PRIVATE_FILE"
```

Use `--bootstrap` only instead of `--previous` for the first approved checkpoint. A failed, missing or stale
verification must freeze protected operations and page security. Compare the last known-good range before resumption.
The verifier detects changes to anchored history. Events newer than the last external checkpoint still need independent custody.

To display collector data mount an atomically replaced read-only JSON file at Operations__SnapshotPath on
Admin. Supply environment, observed (UTC), windowSeconds, loginFailures, lockouts, redemptions, redemptionP95Ms,
statusP95Ms, statusP99Ms, smsAttempts, keyMisses, limiterAvailable, syntheticLogin and auditVerified.
Use null for missing measurements. Send a null redemption percentile only with an integer zero redemption count during a quiet window. The dashboard marks stale or unavailable observations, and queries the DB
separately for live backlog, quarantine and unresolved case age. Keep alerts independent of this browser.
Run `python3 scripts/ops/check_observations.py --sample "$SAMPLE" --environment "$DEPLOYMENT_ENV" --limits "$LIMITS"`
once a minute on the independent collector. Supply a JSON limits file with approved positive loginFailures,
lockouts, smsAttempts and keyMisses thresholds per sampling window. Route its stdout and stderr to the
environment Log Analytics workspace, set operational_observer_name to that Container App and enable steady-state
log alerts. A missing heartbeat for five minutes or a failed check alerts the configured action group. Verify
actual recipients and recovery with a controlled drill before promotion. This repository does not deploy
the external collector or choose spending limits for a product.

Run `scripts/ops/restore-rehearsal.sh` only on a quiescent isolated deployment. It checks the database,
selected decision history, secret recovery, Host canary and Worker readiness. Admin roles on the restored target
cannot log in. Keep all ingress closed until independent post-backup denials, grants, suppressed identities,
registration versions, notice deadlines and stream positions reconcile. Invalidate uncertain sessions before
any resumption. A successful local rehearsal cannot establish production RTO or RPO.

## Passkey pilot and receiver evidence

Enable the passkeys master switch and the separate PasskeyPilot__Visible, PasskeyPilot__Enroll and
PasskeyPilot__Authenticate settings only after RP origin, fallback and enrollment support are verified.
Use the exact issuer authority and require user verification. Treat the resulting login as primary authentication.
Enrolled additional factors remain mandatory. Password reset retires passkeys. An ordinary signed-in password
change preserves them. Registration and removal enqueue security notices. Never force the last usable method off.

Enable SessionsEvents__ApplicationReceivers only for negotiated receivers. Check application per event UUID
and product position. Preserve holes in the stream. The product must independently deny a revoked session
on receipt and reject stale session issuance. For review changes, use the monotonic v2 revision contract.
A real pilot requires product-owned local permission checks and measured application evidence for every receiver.
