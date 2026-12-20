namespace Sankrav.Identity.Migrations;

internal static class Stage6Schema
{
    internal const string Create = """
        ALTER TABLE public."AspNetUsers"
          ADD CONSTRAINT chk_aspnetusers_contact_version CHECK (contact_version >= 0);

        UPDATE public.identity_session_client_bindings b
        SET product = cr.product
        FROM public.identity_client_registrations cr
        WHERE cr.client_id = b.client_id AND b.product = '';

        CREATE INDEX ix_identity_session_client_bindings_product_sid
          ON public.identity_session_client_bindings (product, session_id)
          INCLUDE (subject, revoked_at_utc, client_id);

        CREATE INDEX ix_identity_session_client_bindings_subject_product
          ON public.identity_session_client_bindings (subject, product)
          WHERE revoked_at_utc IS NULL;

        CREATE INDEX ix_identity_provider_sessions_active_expiry
          ON public.identity_provider_sessions (LEAST(idle_expires_at_utc, absolute_expires_at_utc))
          WHERE revoked_at_utc IS NULL;

        CREATE FUNCTION public.reject_immutable_session_mutation() RETURNS trigger LANGUAGE plpgsql AS $guard$
        BEGIN
          RAISE EXCEPTION 'Revoked sessions cannot be reactivated and absolute expiry cannot be extended'
            USING ERRCODE = '23514';
        END
        $guard$;

        CREATE TRIGGER immutable_revoked_provider_session
          BEFORE UPDATE ON public.identity_provider_sessions FOR EACH ROW
          WHEN ((OLD.revoked_at_utc IS NOT NULL AND NEW.revoked_at_utc IS NULL)
            OR NEW.absolute_expires_at_utc > OLD.absolute_expires_at_utc)
          EXECUTE FUNCTION public.reject_immutable_session_mutation();

        CREATE TABLE public.identity_product_links (
          product varchar(128) NOT NULL,
          actor uuid NOT NULL REFERENCES public."AspNetUsers"("Id"),
          state varchar(32) NOT NULL CHECK (state IN ('active', 'disconnected')),
          linked_at_utc timestamptz NOT NULL,
          disconnected_at_utc timestamptz,
          protected_history boolean NOT NULL DEFAULT false,
          protected_at_utc timestamptz,
          updated_at_utc timestamptz NOT NULL,
          PRIMARY KEY (product, actor)
        );
        CREATE INDEX ix_identity_product_links_actor_active
          ON public.identity_product_links (actor, product)
          WHERE state = 'active';

        CREATE FUNCTION public.reject_protection_clearance() RETURNS trigger LANGUAGE plpgsql AS $guard$
        BEGIN
          RAISE EXCEPTION 'Monotonic protection history cannot be cleared' USING ERRCODE = '23514';
        END
        $guard$;

        CREATE TRIGGER immutable_product_link_protection
          BEFORE UPDATE ON public.identity_product_links FOR EACH ROW
          WHEN (OLD.protected_history AND NOT NEW.protected_history)
          EXECUTE FUNCTION public.reject_protection_clearance();

        CREATE TABLE public.identity_signal_receipts (
          product varchar(128) NOT NULL,
          signal_id varchar(128) NOT NULL,
          actor uuid NOT NULL REFERENCES public."AspNetUsers"("Id"),
          signal_type varchar(64) NOT NULL CHECK (signal_type IN (
            'LinkEstablished', 'ProtectedBusinessHistoryEstablished', 'ReviewStatus', 'ApplicationDisconnect')),
          case_id varchar(128),
          review_status varchar(128),
          received_at_utc timestamptz NOT NULL,
          PRIMARY KEY (product, signal_id)
        );
        CREATE INDEX ix_identity_signal_receipts_actor
          ON public.identity_signal_receipts (actor, received_at_utc DESC);

        CREATE TABLE public.identity_product_stream_counters (
          product varchar(128) PRIMARY KEY,
          last_position bigint NOT NULL DEFAULT 0 CHECK (last_position >= 0),
          updated_at_utc timestamptz NOT NULL
        );

        CREATE TABLE public.identity_event_outbox (
          id uuid PRIMARY KEY,
          product varchar(128) NOT NULL,
          stream_position bigint NOT NULL CHECK (stream_position > 0),
          actor uuid NOT NULL REFERENCES public."AspNetUsers"("Id"),
          event_type varchar(64) NOT NULL CHECK (event_type IN (
            'ProfileChanged', 'ContactChanged', 'VerificationWithdrawn', 'SessionRevoked',
            'SecurityRevisionChanged', 'AccountDisabled', 'AccountEnabled',
            'DeletionReviewRequested', 'AccountClosed')),
          occurred_at_utc timestamptz NOT NULL,
          payload_version integer NOT NULL DEFAULT 1 CHECK (payload_version = 1),
          payload_json text NOT NULL CHECK (octet_length(payload_json) <= 4096),
          priority smallint NOT NULL DEFAULT 10 CHECK (priority IN (1, 10)),
          origin_product varchar(128),
          logout_scope varchar(16) CHECK (logout_scope IS NULL OR logout_scope IN ('session', 'subject')),
          logout_sid varchar(128),
          logout_client_ids text[],
          logout_delivered_client_ids text[],
          status varchar(24) NOT NULL DEFAULT 'pending'
            CHECK (status IN ('pending', 'in_progress', 'delivered', 'logout_paused', 'quarantined')),
          attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
          next_attempt_at_utc timestamptz NOT NULL,
          lease_id uuid,
          lease_expires_at_utc timestamptz,
          event_delivered_at_utc timestamptz,
          delivered_at_utc timestamptz,
          last_error_code varchar(64)
        );
        CREATE UNIQUE INDEX ux_identity_event_outbox_product_position
          ON public.identity_event_outbox (product, stream_position);
        CREATE INDEX ix_identity_event_outbox_pending_claim
          ON public.identity_event_outbox (priority ASC, next_attempt_at_utc ASC, stream_position ASC)
          WHERE status IN ('pending', 'in_progress');
        CREATE INDEX ix_identity_event_outbox_delivered_cleanup
          ON public.identity_event_outbox (delivered_at_utc)
          WHERE status = 'delivered';
        CREATE INDEX ix_identity_event_outbox_actor_pending
          ON public.identity_event_outbox (actor, product)
          WHERE status IN ('pending', 'in_progress');
        CREATE INDEX ix_identity_event_outbox_product_logout_sid
          ON public.identity_event_outbox (product, logout_sid)
          WHERE logout_sid IS NOT NULL;
        CREATE INDEX ix_identity_event_outbox_quarantined_product
          ON public.identity_event_outbox (product, occurred_at_utc)
          WHERE status = 'quarantined';
        CREATE INDEX ix_identity_event_outbox_logout_paused
          ON public.identity_event_outbox (product)
          WHERE status = 'logout_paused';
        CREATE INDEX ix_identity_event_outbox_product_actor_revocation
          ON public.identity_event_outbox (product, actor, occurred_at_utc DESC)
          WHERE event_type IN ('SecurityRevisionChanged', 'AccountDisabled', 'AccountClosed');
        CREATE UNIQUE INDEX ux_identity_event_outbox_product_logout_sid_repaired
          ON public.identity_event_outbox (product, logout_sid)
          WHERE last_error_code = 'tombstone_repaired' AND logout_sid IS NOT NULL;

        CREATE TABLE public.identity_session_tombstones (
          session_id varchar(128) PRIMARY KEY,
          actor uuid NOT NULL REFERENCES public."AspNetUsers"("Id"),
          revoked_at_utc timestamptz NOT NULL,
          retain_until_utc timestamptz NOT NULL
        );
        CREATE INDEX ix_identity_session_tombstones_retain_until
          ON public.identity_session_tombstones (retain_until_utc);
        CREATE INDEX ix_identity_session_tombstones_actor
          ON public.identity_session_tombstones (actor, revoked_at_utc DESC);

        CREATE TABLE public.identity_event_key_references (
          key_id varchar(128) PRIMARY KEY,
          algorithm varchar(32) NOT NULL DEFAULT 'RS256',
          state varchar(32) NOT NULL CHECK (state IN ('Next', 'Current', 'Previous', 'Retired', 'Denied')),
          public_jwk text NOT NULL,
          created_at_utc timestamptz NOT NULL,
          state_changed_at_utc timestamptz,
          activated_at_utc timestamptz,
          retired_at_utc timestamptz,
          denied_at_utc timestamptz
        );
        CREATE UNIQUE INDEX uq_identity_event_key_references_single_current
          ON public.identity_event_key_references ((1))
          WHERE state = 'Current';

        CREATE TRIGGER immutable_denied_event_key
          BEFORE UPDATE ON public.identity_event_key_references FOR EACH ROW
          WHEN (OLD.state = 'Denied' AND NEW.state <> 'Denied')
          EXECUTE FUNCTION public.reject_denied_key_reinstatement();

        CREATE TABLE public.identity_delivery_controls (
          scope_kind varchar(16) NOT NULL CHECK (scope_kind IN ('product_events', 'client_logout')),
          scope_key varchar(128) NOT NULL,
          enabled boolean NOT NULL DEFAULT true,
          updated_by varchar(120) NOT NULL,
          updated_at_utc timestamptz NOT NULL,
          reason varchar(300) NOT NULL DEFAULT '',
          PRIMARY KEY (scope_kind, scope_key)
        );
        """;

    internal const string Drop = """
        DROP TABLE IF EXISTS public.identity_delivery_controls;
        DROP TRIGGER IF EXISTS immutable_denied_event_key ON public.identity_event_key_references;
        DROP TABLE IF EXISTS public.identity_event_key_references;
        DROP TABLE IF EXISTS public.identity_session_tombstones;
        DROP TABLE IF EXISTS public.identity_event_outbox;
        DROP TABLE IF EXISTS public.identity_product_stream_counters;
        DROP TABLE IF EXISTS public.identity_signal_receipts;
        DROP TRIGGER IF EXISTS immutable_product_link_protection ON public.identity_product_links;
        DROP FUNCTION IF EXISTS public.reject_protection_clearance();
        DROP TABLE IF EXISTS public.identity_product_links;
        DROP TRIGGER IF EXISTS immutable_revoked_provider_session ON public.identity_provider_sessions;
        DROP FUNCTION IF EXISTS public.reject_immutable_session_mutation();
        DROP INDEX IF EXISTS public.ix_identity_provider_sessions_active_expiry;
        DROP INDEX IF EXISTS public.ix_identity_session_client_bindings_subject_product;
        DROP INDEX IF EXISTS public.ix_identity_session_client_bindings_product_sid;
        ALTER TABLE public."AspNetUsers" DROP CONSTRAINT IF EXISTS chk_aspnetusers_contact_version;
        """;
}
