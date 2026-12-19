namespace Sankrav.Identity.Migrations;

internal static class OidcSchema
{
    internal const string Create = """
        ALTER TABLE public.identity_client_registrations
          ADD CONSTRAINT fk_identity_client_registrations_application
            FOREIGN KEY (application_id) REFERENCES public."OpenIddictApplications"("Id") ON DELETE CASCADE,
          ADD CONSTRAINT chk_identity_client_type
            CHECK (client_type IN ('public', 'confidential')),
          ADD CONSTRAINT chk_identity_client_forbidden_product
            CHECK (lower(product) NOT IN ('licensing-admin', 'licensing_admin', 'licensing', 'admin')
              AND NOT (lower(product) = 'garage' AND lower(platform) = 'apple')),
          ADD CONSTRAINT chk_identity_client_key_references
            CHECK ((client_type = 'public' AND cardinality(key_references) = 0)
              OR (client_type = 'confidential' AND cardinality(key_references) BETWEEN 1 AND 4));

        ALTER TABLE public.identity_session_client_bindings
          ADD CONSTRAINT fk_identity_session_client_bindings_subject
            FOREIGN KEY (subject) REFERENCES public."AspNetUsers"("Id");

        CREATE FUNCTION public.reject_denied_key_reinstatement() RETURNS trigger LANGUAGE plpgsql AS $guard$
        BEGIN
          RAISE EXCEPTION 'Denied signing keys cannot be reinstated' USING ERRCODE = '23514';
        END
        $guard$;

        CREATE TRIGGER immutable_denied_signing_key BEFORE UPDATE ON public.identity_key_references FOR EACH ROW
          WHEN (OLD.state = 'Denied' AND NEW.state <> 'Denied')
          EXECUTE FUNCTION public.reject_denied_key_reinstatement();

        CREATE UNIQUE INDEX uq_identity_key_references_single_current
          ON public.identity_key_references ((1))
          WHERE state = 'Current';

        CREATE INDEX ix_openiddict_tokens_expiration_id
          ON public."OpenIddictTokens" ("ExpirationDate", "Id")
          WHERE "ExpirationDate" IS NOT NULL;

        CREATE INDEX ix_openiddict_authorizations_prune
          ON public."OpenIddictAuthorizations" ("CreationDate", "Id")
          WHERE "Type" = 'ad_hoc' OR "Status" <> 'valid';
        """;

    internal const string Drop = """
        DROP INDEX IF EXISTS public.ix_openiddict_authorizations_prune;
        DROP INDEX IF EXISTS public.ix_openiddict_tokens_expiration_id;
        DROP INDEX IF EXISTS public.uq_identity_key_references_single_current;
        DROP TRIGGER IF EXISTS immutable_denied_signing_key ON public.identity_key_references;
        DROP FUNCTION IF EXISTS public.reject_denied_key_reinstatement();
        """;
}
