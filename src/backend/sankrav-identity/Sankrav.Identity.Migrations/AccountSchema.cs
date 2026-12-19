namespace Sankrav.Identity.Migrations;

internal static class AccountSchema
{
    internal const string Create = """
        ALTER TABLE "AspNetUsers" ADD CONSTRAINT account_state CHECK
          ("Status" IN ('pending','active','disabled','closed') AND security_revision > 0 AND "ProfileVersion" > 0);
        CREATE FUNCTION reject_account_history_rewrite() RETURNS trigger LANGUAGE plpgsql AS $guard$
        BEGIN
          RAISE EXCEPTION 'Immutable account history' USING ERRCODE = '23514';
        END
        $guard$;
        CREATE TRIGGER immutable_account_history BEFORE UPDATE ON "AspNetUsers" FOR EACH ROW
          WHEN (OLD."Id" <> NEW."Id" OR OLD.security_revision > NEW.security_revision
            OR (OLD."ProtectedRecovery" AND NOT NEW."ProtectedRecovery")
            OR ((OLD."SecurityStamp" IS DISTINCT FROM NEW."SecurityStamp") <> (OLD.security_revision <> NEW.security_revision)))
          EXECUTE FUNCTION reject_account_history_rewrite();

        CREATE TABLE account_contact (
          id uuid PRIMARY KEY, actor uuid NOT NULL REFERENCES "AspNetUsers", kind text NOT NULL CHECK(kind IN ('email','phone')),
          original varchar(320) NOT NULL, normalized varchar(320) NOT NULL, notice bytea NOT NULL,
          purpose text NOT NULL DEFAULT 'login' CHECK(purpose IN ('login','profile')),
          state text NOT NULL CHECK(state IN ('pending','verified','retired')), verified_at timestamptz,
          revision bigint NOT NULL DEFAULT 1, CHECK(state <> 'verified' OR verified_at IS NOT NULL)
        );
        CREATE UNIQUE INDEX contact_login ON account_contact(kind,normalized) WHERE state='verified' AND purpose='login';
        CREATE UNIQUE INDEX contact_pending ON account_contact(kind,normalized) WHERE state='pending' AND purpose='login';
        CREATE INDEX contact_owner ON account_contact(actor,kind,state);

        CREATE TABLE account_quarantine (
          kind text NOT NULL, normalized varchar(320) NOT NULL, owner_id uuid NOT NULL REFERENCES "AspNetUsers",
          claimant uuid NOT NULL REFERENCES "AspNetUsers", recorded timestamptz NOT NULL, PRIMARY KEY(kind,normalized)
        );
        CREATE TABLE account_challenge (
          id uuid PRIMARY KEY, actor uuid NOT NULL REFERENCES "AspNetUsers", contact uuid NOT NULL REFERENCES account_contact,
          pending_hash text, purpose text NOT NULL, revision bigint NOT NULL, digest bytea NOT NULL, link_digest bytea,
          code_until timestamptz NOT NULL, expires timestamptz NOT NULL, attempts int NOT NULL DEFAULT 0,
          consumed timestamptz, issued timestamptz NOT NULL
        );
        CREATE UNIQUE INDEX challenge_current ON account_challenge(actor,purpose) WHERE consumed IS NULL;
        CREATE INDEX challenge_expiration ON account_challenge(expires);
        CREATE TABLE account_delivery (
          id uuid PRIMARY KEY, challenge uuid REFERENCES account_challenge ON DELETE CASCADE,
          actor uuid NOT NULL, sms bool NOT NULL, payload bytea NOT NULL CHECK(octet_length(payload) <= 8192),
          due timestamptz NOT NULL, expires timestamptz NOT NULL, lease uuid, attempts int NOT NULL DEFAULT 0
        );
        CREATE INDEX delivery_ready ON account_delivery(due);
        CREATE INDEX delivery_expiration ON account_delivery(expires);
        CREATE INDEX delivery_challenge ON account_delivery(challenge);
        CREATE INDEX delivery_owner ON account_delivery(actor) WHERE challenge IS NOT NULL;

        CREATE TABLE account_limit (
          bucket text PRIMARY KEY, until_at timestamptz NOT NULL, hits int NOT NULL
        );
        CREATE INDEX limit_expiration ON account_limit(until_at);
        CREATE TABLE account_audit (
          id uuid PRIMARY KEY DEFAULT gen_random_uuid(), actor uuid, method text NOT NULL, outcome text NOT NULL,
          recorded timestamptz NOT NULL
        );
        CREATE INDEX audit_history ON account_audit(actor,recorded);
        CREATE TABLE account_event (
          id uuid PRIMARY KEY DEFAULT gen_random_uuid(), actor uuid NOT NULL REFERENCES "AspNetUsers",
          event_type text NOT NULL, revision bigint NOT NULL, recorded timestamptz NOT NULL
        );
        """;

    internal const string Drop = """
        DROP VIEW IF EXISTS account_sms_budget;
        DROP TABLE account_event, account_audit, account_limit, account_delivery, account_challenge, account_quarantine, account_contact;
        DROP TRIGGER immutable_account_history ON "AspNetUsers";
        DROP FUNCTION reject_account_history_rewrite();
        ALTER TABLE "AspNetUsers" DROP CONSTRAINT account_state;
        """;
}
