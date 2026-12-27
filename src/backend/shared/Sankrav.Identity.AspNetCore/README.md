# Sankrav.Identity.AspNetCore

Register exact HTTPS callback and sign-out URLs per environment. Keep event and back-channel logout
routes on a separate TLS origin restricted to Identity. If clients share a browser origin, select the
client from trusted product routing. Never accept a client choice from a browser header.

Authentication grants no product role. Issue the product session only after the local transaction commits.

Share a durable, product-specific Data Protection key ring and transactional attempt, session and inbox
stores across replicas. Enforce antiforgery on browser submissions. Keep credentials, proofs, callback
queries and request bodies out of logs. End local access on logout even if central confirmation is pending.
Never put an ID token in browser storage to avoid confirmation.

Enable invitations only with a dedicated credential and a working `/join` page. Strip the fragment
immediately, keep the handoff in memory and complete it in the original tab and session. Recheck the
local offer at commit. Reject a conflicting signed-in user or failed handoff without enrolling anyone.

For runtime assignment, provision a workload certificate for mutual TLS. Report success only after a
real test sign-in passes current Identity status and local access checks. Acknowledging a configuration
change proves neither. Require event confirmation if the product depends on proof of application.
