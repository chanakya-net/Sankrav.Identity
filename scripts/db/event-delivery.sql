-- One environment per Identity database. Only the operator API can append a setting.
CREATE TABLE public.identity_delivery_setting (
    version bigint PRIMARY KEY CHECK (version > 0),
    idle_fallback_minutes integer NOT NULL CHECK (idle_fallback_minutes > 0),
    changed_at timestamptz NOT NULL DEFAULT statement_timestamp()
);
INSERT INTO public.identity_delivery_setting(version, idle_fallback_minutes) VALUES (1, 10);

CREATE TABLE public.identity_delivery_observation (
    instance text PRIMARY KEY CHECK (length(instance) BETWEEN 1 AND 253),
    version bigint NOT NULL REFERENCES public.identity_delivery_setting(version),
    observed_at timestamptz NOT NULL
);

-- The outbox row and its MVCC version ARE the durable schedule. There is no second
-- write or derived minimum to race against another worker. Fresh events never enter
-- this index, even if their notification was silently lost.
CREATE INDEX ix_identity_event_outbox_due ON public.identity_event_outbox (
    (CASE WHEN status = 'pending' THEN next_attempt_at_utc ELSE lease_expires_at_utc END), id
) INCLUDE (product)
WHERE (status = 'pending' AND attempts > 0) OR status = 'in_progress';

CREATE VIEW public.identity_delivery_deadline WITH (security_invoker = true) AS
SELECT o.id, o.xmin::text AS version,
       CASE WHEN o.status = 'pending' THEN o.next_attempt_at_utc ELSE o.lease_expires_at_utc END AS due
FROM public.identity_event_outbox o
WHERE ((o.status = 'pending' AND o.attempts > 0) OR o.status = 'in_progress')
  AND EXISTS (SELECT 1 FROM public.identity_feature_switches WHERE name = 'event_delivery' AND enabled)
  AND NOT EXISTS (
    SELECT 1 FROM public.identity_delivery_controls d
    WHERE d.scope_kind = 'product_events' AND d.scope_key = o.product AND NOT d.enabled
  )
ORDER BY due, o.id LIMIT 1;
