# Shared product invitations

A product registers an offer, owns its local role and reserves its workspace membership. Sankrav Identity verifies the invited address, the current account and its MFA session. Only Identity sends the invitation message. The product receives a masked address and a delivery state. `Submitted` means the relay accepted the message. It does not confirm inbox delivery.

## Register a product client

Register a confidential web client with one HTTPS origin, a callback under that origin and the product continuation at `/join`. Set the invitation return key to `join`. Provision a separate, random service credential of at least 32 characters per client and environment, named `identity--product-invitation--<client-id>`. Grant read access only to the Identity host and that client’s trusted server. Keep event delivery and SMTP credentials separate. When rotating the key, account for the host’s credential cache of up to 60 seconds.

Opt each client in by its exact registration ID under the Identity host's `Invitations:Clients` list. With no entries the host rejects every invitation API caller before any vault read. The local settings include the simulation, MetaTest, Garage, Retail and stub web client registrations. An explicit production setting for Messaging is `Invitations__Clients__0=messages-web-production`. The host briefly caches missing keys and access-denied vault responses for five seconds.

The hosted Messaging clients are `messages-web-production`, `messages-sim-web-test` and `messages-metatest-web-test`. The OpenTofu host secret list includes the matching references. Provision the values in the corresponding vault before enabling the client. For another product, add only its own invitation key to the host's allowed secret names and configure its server-side credential source.

## Invitation lifetime

Each product supplies the expiry of every offer. Identity checks new offers against the registration's
maximum lifetime and refuses excessive durations. An identical retry uses the original offer even if the
limit has since fallen. For an offer cancelled before delivery, Identity retains the refusal beyond the
configured lifetime to cover clock drift. Known offers are also covered through their original expiry.
An offer cancelled before registration has no recorded expiry. Its denial lasts through the maximum
configurable window so a later increase cannot revive it. The initial maximum is one day unless the seed supplies
`invitationDays`. Garage and Retail start at seven days. Reseeding preserves operator changes.
See [operator instructions](identity-admin.md#invitation-limits) and [Retail setup](retail-integration.md).

## Local development

Use the matching local Identity checkout and project name. The local migration service runs `deploy` and `seed --bootstrap-local-secrets`. Rebuild the migration service together with the host and worker on upgrade. The local bootstrap creates missing keys for local product registrations and preserves existing keys.

From the Identity repository, use a private parent directory with mode 0700. For a new Messaging handoff, run

```sh
python3 scripts/dev/prepare-messaging.py "$IDENTITY_PROJECT" sim "$OPERATOR_IDENTITY_DIRECTORY"
```

For an existing matching handoff, run

```sh
python3 scripts/dev/prepare-messaging.py "$IDENTITY_PROJECT" sim "$OPERATOR_IDENTITY_DIRECTORY" --upgrade
```

The upgrade compares the existing four credentials and CA against the selected project and mode. It adds only the missing client-specific invitation secret. A mismatch leaves the existing handoff intact. Prepare a new directory for a different stack. Use `metatest` only with its own credentials and explicitly authorized test environment.

## Product SDK

Pin Contracts, Client and AspNetCore together at `1.1.0-preview.6`. Supply the credential name in the client section under `CredentialReferences:Invitations`. A Messaging simulation sets `OperatorIdentity__CredentialReferences__Invitations=identity--product-invitation--messages-sim-web-local`. Keep the credential value in the server's mounted credential directory. Never place it in browser configuration.

- Use `IInvitationClient.RegisterAsync` with the immutable invitation UUID, version, workspace, destination, expiry and return key. Repeat the same request after an ambiguous result. Use `StatusAsync` and `CancelAsync` with the matching reference and challenge ID. If the registration response is lost, use `CancelOfferAsync` with the original offer reference. Identity returns a cancelled receipt even when the offer has yet to arrive and prevents delayed registration. On HTTP 429 wait for `IdentityClientException.RetryAfterSeconds` before retrying. Use a bounded backoff when the header is missing.
- The client sends POST requests to `/api/v1/invitations/register`, `/status`, `/cancel`, `/cancel-offer` and `/resolve` under the same prefix. It supplies a Bearer credential and `X-Sankrav-Client`. The host derives the product from the registered client. A mismatched challenge or unavailable offer cannot authorize a user.
- Register `IIdentityInvitationCompletion` alongside ordinary `IIdentityCompletion`. The product landing page removes the `/join#` fragment immediately. Keep the opaque handoff in memory. From the same origin, send `{tabDigest, handoff}` to `POST /auth/identity/invitation` with `X-CSRF`. Require a signed-out product session. Use the standard tab secret and callback completion flow. The protected browser attempt carries the handoff through sign-in. The ordinary start route rejects `/join`.
- Resolve the exact invitation over the authenticated back channel with the verified OIDC subject, session ID and security revision. Check the evidence against the current online status, contact revision, workspace and unexpired local offer before committing membership. An expired or denied invitation must never fall through to ordinary account linking. Keep `openid` as the only scope. Exclude credentials, mail contents, request bodies, URL fragments and identity evidence from logging.

## Worker SMTP

Set `Delivery__ForwardToExternalSinks=true` only in a configured worker. Use `Delivery__SmtpHost`, `Delivery__SmtpPort`, `Delivery__FromAddress`, `Delivery__SmtpUsername` and `Delivery__SmtpPasswordFile`. Mount the last setting as an absolute path to a worker-readable secret file containing one password. The worker reads it for each attempt. Do not put the password into a command line or environment variable. Keep recipient allowlists enabled where required.

Choose `Delivery__SmtpSecurity=StartTls` for required STARTTLS, commonly on port 587, or `SslOnConnect` for implicit TLS, commonly on port 465. Omitting the mode defaults to required STARTTLS for authenticated connections. Certificate validation remains enabled. Missing credentials, unsupported security modes, unavailable TLS and SMTP rejection return a failed submission to the outbox without retaining provider response text.

The existing local Compose worker uses `identity-mailpit:1025` without credentials. Plaintext is limited to Local, Development or Testing with the internal Mailpit endpoint or loopback, no credential configuration and no TLS request. Never configure a hosted worker to use the local environment.
