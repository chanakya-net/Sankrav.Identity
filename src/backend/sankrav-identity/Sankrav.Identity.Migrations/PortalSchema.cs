namespace Sankrav.Identity.Migrations;

internal static class PortalSchema
{
    internal const string Create = """
        CREATE TABLE public.account_factor (
          id uuid PRIMARY KEY,
          actor uuid NOT NULL REFERENCES public."AspNetUsers"("Id"),
          method text NOT NULL CHECK (method IN ('totp')),
          label varchar(100) NOT NULL DEFAULT 'Authenticator app',
          protected_secret bytea NOT NULL CHECK (octet_length(protected_secret) BETWEEN 29 AND 512),
          state text NOT NULL CHECK (state IN ('active', 'revoked')),
          enrolled_at_utc timestamptz NOT NULL,
          revoked_at_utc timestamptz,
          last_used_step bigint,
          CHECK (state <> 'revoked' OR revoked_at_utc IS NOT NULL)
        );
        CREATE UNIQUE INDEX ux_account_factor_active_method
          ON public.account_factor (actor, method)
          WHERE state = 'active';
        CREATE INDEX ix_account_factor_actor_state
          ON public.account_factor (actor, state);

        CREATE TABLE public.account_recovery_code (
          id uuid PRIMARY KEY,
          actor uuid NOT NULL REFERENCES public."AspNetUsers"("Id"),
          batch_id uuid NOT NULL,
          code_digest bytea NOT NULL CHECK (octet_length(code_digest) = 32),
          created_at_utc timestamptz NOT NULL,
          consumed_at_utc timestamptz
        );
        CREATE UNIQUE INDEX ux_account_recovery_code_active
          ON public.account_recovery_code (actor, code_digest)
          WHERE consumed_at_utc IS NULL;
        CREATE INDEX ix_account_recovery_code_actor_unused
          ON public.account_recovery_code (actor)
          WHERE consumed_at_utc IS NULL;

        CREATE TABLE public.identity_provider_sessions (
          session_id varchar(128) PRIMARY KEY,
          actor uuid NOT NULL REFERENCES public."AspNetUsers"("Id"),
          auth_time_utc timestamptz NOT NULL,
          amr text[] NOT NULL CHECK (cardinality(amr) BETWEEN 1 AND 8),
          mode varchar(16) NOT NULL CHECK (mode IN ('remembered', 'browser', 'shared')),
          device_label varchar(160) NOT NULL DEFAULT '',
          created_at_utc timestamptz NOT NULL,
          last_seen_at_utc timestamptz NOT NULL,
          idle_expires_at_utc timestamptz NOT NULL,
          absolute_expires_at_utc timestamptz NOT NULL,
          security_revision bigint NOT NULL CHECK (security_revision > 0),
          revoked_at_utc timestamptz,
          revocation_reason varchar(64)
        );
        CREATE INDEX ix_identity_provider_sessions_actor_active
          ON public.identity_provider_sessions (actor, last_seen_at_utc DESC, session_id DESC)
          WHERE revoked_at_utc IS NULL;

        CREATE INDEX ix_account_audit_actor_recorded_id
          ON public.account_audit (actor, recorded DESC, id DESC);

        ALTER TABLE public."AspNetUsers"
          ADD COLUMN IF NOT EXISTS mfa_failed_count integer NOT NULL DEFAULT 0,
          ADD COLUMN IF NOT EXISTS mfa_lockout_end_utc timestamptz NULL,
          ADD COLUMN IF NOT EXISTS mfa_lockout_level integer NOT NULL DEFAULT 0;
        """;

    internal const string Drop = """
        ALTER TABLE public."AspNetUsers"
          DROP COLUMN IF EXISTS mfa_lockout_level,
          DROP COLUMN IF EXISTS mfa_lockout_end_utc,
          DROP COLUMN IF EXISTS mfa_failed_count;
        DROP INDEX IF EXISTS public.ix_account_audit_actor_recorded_id;
        DROP TABLE IF EXISTS public.identity_provider_sessions;
        DROP TABLE IF EXISTS public.account_recovery_code;
        DROP TABLE IF EXISTS public.account_factor;
        """;
}
