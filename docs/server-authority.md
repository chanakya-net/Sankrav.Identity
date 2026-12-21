# Approve an application server

A server is the application backend that handles sign-in and receives private logout and event notifications.
The team that operates the backend supplies its deployment details. A platform operator requests approval in
**Identity Admin → Servers**. A separate directory reviewer checks the request against independent records.
Approval makes the server eligible for selection in Applications. The application stays unpublished.

## Prepare the backend once

1. Install the [runtime adapter](publishing-adapter.md) and configure the trusted Identity issuer and publisher.
   Give this backend a unique client certificate for mutual TLS. Keep its private key on the backend.
2. Set up two distinct HTTPS origins on port 443. Each must be a lowercase hostname under the local
   `sankrav.test` zone. Supply just the scheme and hostname, without paths or trailing slashes. Route one to
   the public application and the other to the private receiver. Check both DNS records from the publisher
   network. Public and private addresses must be in their respective deployment ranges.
3. Gather the server ID, team, public and private origins and full SHA-256 fingerprint of the workload
   certificate from your deployment inventory. Use an independent source of truth for the team, certificate,
   domain control and network addresses. Never paste a key, password or one-time code in a server field.
4. Use a global operator with application read and management rights to request approval in **Servers**.
   Confirm with fresh MFA. The request lasts 24 hours. Keep the adapter running so it polls `/binding`
   using the workload certificate. An unbound server receives HTTP 204 and can still prove key possession.

Running an application in Docker alone does not prepare this integration. If the application lacks the
adapter, certificate or network routes, save the application draft and ask the backend owner to prepare it.
The review tool cannot discover containers, attach networks or install certificates.

## Review in Identity Admin

1. Sign in as a different global operator with `applications.read` and `applications.approve`. Open
   **Servers → Awaiting verification**. The submitter cannot decide their own request. Application review
   is a separate action after a server has been selected.
2. Review the submitter, team, server ID, certificate fingerprint, public and private domains and every
   address against an independent deployment record. The publisher checks recent mutual TLS possession,
   certificate lifetime, DNS answers and network policy automatically. Use **Refresh status** if verification
   is still running. Registration checks later exercise the actual HTTPS endpoints.
3. Choose **Approve** only when ownership and the exact details match your independent records.
   Choose **Reject** for incorrect requests, including ones with incomplete checks. Ask the submitter to
   correct and resubmit a rejected request.
4. Enter a non-sensitive evidence reference (4–120 ASCII letters, digits, dots, underscores or hyphens),
   confirm the review and provide your password and a fresh authenticator code. The operator session and
   proof must still be valid when the publisher processes the decision. It rechecks DNS and the observed
   certificate on approval. Changed addresses require a new review.
5. Check **Previous requests** and the server directory for the final result. The application operator
   can now reopen the draft and refresh approved servers. No Desktop tool or directory key is needed.

## Update an approved server

Open **Servers → Update server** next to the approved server. Its ID and owning team stay fixed.
Use a new registration for a different workload. A change request and an ordinary renewal both
require an independent reviewer and fresh MFA. A changed directory version invalidates earlier
application approvals that depend on it. Return those applications for a fresh review.

- **Multiple public addresses**. Supply the main HTTPS origin and up to eleven additional origins,
  one per line. The verifier checks each domain and its DNS answers separately. Keep all origins used
  by registered callback and signed-out addresses. Add the replacement origin first, republish the
  affected clients and only then remove the previous origin.
- **Changed DNS or private receiver**. After provisioning the destination, submit an update even if
  the hostname stayed the same. Confirm the proposed IP addresses against independent records.
  Updating the directory leaves existing client registrations, callback routes, delivery endpoints
  and worker IP permissions unchanged. To move private delivery, publish a reviewed application
  revision with the new receiver. Keep the old service and route available until that switch.
  Changing DNS first on a live receiver can interrupt delivery until the revision is active.
- **Certificate rotation**. Install a dedicated replacement client certificate on the application
  side. Enter its public SHA-256 fingerprint. Connect it to the publisher while the original
  certificate continues serving existing requests. The replacement must be observed on `/binding`
  before approval. Once approved it can immediately read this workload's active profiles and
  credentials. The prior certificate loses future binding access. This does not erase material
  already held by the old runtime. Retire the old certificate and address possible credential
  exposure separately with the deployment owner.
- **Renewal**. For an unchanged deployment choose **Request renewal**. Renewal verifies the current
  certificate, all approved origins and DNS permissions and must extend the current expiry.

## Optional independent directory integration

The existing mTLS directory channel remains available to separately authorized directory custodians.
It uses its own authority outside operator sessions. Do not provide those credentials to console operators.
The legacy request helper lists single-origin registrations and single-origin renewals only. Use
the console for server updates and multi-origin requests so each origin can be checked independently.

On the authorized local Mac, open **Desktop → Sankrav Local → 6 - Review server.command**.
The reviewer can also run the helper from the Identity checkout with the private installation directory.

```sh
python3 scripts/dev/review-server.py "$D/identity"
```

Here `D` is the installation directory used by the Desktop launchers. For the repository's separate
guided-local installation use `.local-certs/guided-local` as the argument. Add `--terminal` for text prompts
or `--check` for a read-only check that prints only the pending count.

- Choose the request. Compare the owning team, environment, both domains and **all 64 fingerprint digits**
  with independently verified inventory. Cancel if you cannot establish ownership. Choose **Reject** for
  an incorrect request. **Verified** proceeds to the address check.
- Compare every public and private address returned by the publisher with the approved network assignments.
  The publisher checks both DNS answers again when recording approval. A changed answer requires fresh review.
- Enter the reference for the independent verification record. Use 4–120 ASCII letters, digits, dots, hyphens
  or underscores. Keep sensitive information out of this field. Confirm **Approve** or **Reject** explicitly.
  Cancelling before confirmation leaves the request pending.
- Refresh **Servers** to see the decision. Return to the saved application and refresh the approved server list.
  Choose the newly approved server to continue. Application review, endpoint checks and activation remain separate.

The local helper connects only to the configured loopback publisher over mutual TLS. It verifies the
installation CA, IP address and exact publisher certificate. Access to `directory.key` confers directory
authority. Keep it restricted to the independent reviewer, separate from the application and Identity Admin.
A shared macOS login that can read both operator and directory credentials cannot enforce separation between
two people. Use separate credential custodians for real approvals.

## Resolve blockers and renew

- A missing certificate observation means the server must poll `/binding` with the matching valid certificate
  within the last five minutes while the request is pending. Check the workload and publisher trust configuration.
- For a DNS or network error, correct DNS or routing and run the review again. For a conflict or uncertain
  outcome, refresh Servers first. Check for a decision, expiry, withdrawal, authorization changes or changed DNS.
- Approval lasts up to 30 days and ends by certificate expiry. Renew from **Servers** with a new request and
  independent review while the certificate is valid. Renewal must extend the prior expiry and keep the
  team, identity, certificate, domains and address sets unchanged. Use **Update server** for changes.

## Platform integration

Apply the Admin workspace schema before the publisher grants on upgrades. Apply
`scripts/db/server-changes.sql` after both to add per-origin pins, preserve prior pending requests
and enable publisher checks. Configure the same environment
and DNS zone on Admin and Publisher. The workspace uses the existing global application permissions.
Submitting, withdrawing or renewing consumes an operation-specific proof. The private reviewer has
separate authority. It uses the directory client certificate on these publisher routes.

| Method and route | Result |
| --- | --- |
| GET `/directory/requests` | Pending identities for this environment and the status of certificate verification |
| GET `/directory/requests/{id}` | Public and private IPv4 answers for the reviewer to compare with independent records |
| POST `/directory/requests/{id}` | Decide the exact request with `approve`, `evidence`, `publicAddresses` and `approvedAddresses` |

Use both IP arrays from the preview verbatim for approval. The second array contains private receiver
addresses. Send empty arrays for a rejection. Repeating the same decision is safe. A conflict requires a fresh read.
The request history and the publisher log retain the decision reference. DNS verification and proof of a
client certificate do not prove a correct sign-in implementation. The separate application checks verify
the actual TLS routes, credential access, rehearsal and activation.
