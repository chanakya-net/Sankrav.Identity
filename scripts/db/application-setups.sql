CREATE TABLE public.identity_application_setups(
  id uuid PRIMARY KEY,
  creator uuid NOT NULL,
  version bigint NOT NULL DEFAULT 1 CHECK(version > 0),
  product text NOT NULL,
  new_product boolean NOT NULL,
  client_id text NOT NULL,
  application_id uuid NOT NULL,
  fields jsonb NOT NULL,
  step integer NOT NULL CHECK(step BETWEEN 1 AND 6),
  base_revision bigint NOT NULL CHECK(base_revision >= 0),
  draft_id uuid UNIQUE REFERENCES public.identity_registration_drafts(id),
  discarded boolean NOT NULL DEFAULT false,
  closed boolean NOT NULL DEFAULT false,
  updated_at timestamptz NOT NULL,
  original_version text,
  feedback text
);
CREATE UNIQUE INDEX ux_reserved_application_product ON public.identity_application_setups(product)
  WHERE new_product AND product<>'' AND NOT discarded AND NOT closed;
CREATE UNIQUE INDEX ux_reserved_application_client ON public.identity_application_setups(client_id)
  WHERE client_id<>'' AND NOT discarded AND NOT closed;
CREATE INDEX ix_setup_inbox ON public.identity_application_setups(product,updated_at DESC) WHERE NOT discarded;

ALTER TABLE public.identity_registration_drafts
  ADD COLUMN setup_id uuid REFERENCES public.identity_application_setups(id),
  ADD COLUMN digest text,
  ADD COLUMN cancelled_at timestamptz,
  ADD COLUMN cancelled_by uuid,
  ADD COLUMN cancellation_reason text,
  ADD COLUMN state text NOT NULL DEFAULT 'submitted',
  ADD COLUMN failure text,
  ADD COLUMN generation bigint,
  ADD COLUMN evidence_expires timestamptz,
  ADD COLUMN release_by uuid CHECK(release_by<>proposer),
  ADD COLUMN release_operation uuid UNIQUE,
  ADD COLUMN release_reason text,
  ADD COLUMN release_version uuid,
  ADD COLUMN release_at timestamptz;
CREATE INDEX ix_publishing_history ON public.identity_registration_drafts(client_id,base_revision DESC)
  WHERE cancelled_at IS NULL;

CREATE TABLE public.identity_application_operations(
  id uuid PRIMARY KEY,
  draft_id uuid NOT NULL REFERENCES public.identity_registration_drafts(id),
  action text NOT NULL CHECK(action IN ('verify','publish','test','activate')),
  actor uuid NOT NULL,
  actor_version uuid NOT NULL,
  reason text NOT NULL,
  intent_hash text NOT NULL,
  requested_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  status text NOT NULL DEFAULT 'queued',
  lease_id uuid,
  lease_until timestamptz,
  attempts integer NOT NULL DEFAULT 0,
  retry_at timestamptz NOT NULL DEFAULT now(),
  failure text,
  checks jsonb NOT NULL DEFAULT '[]',
  completed_at timestamptz
);
CREATE INDEX ix_publishing_ready ON public.identity_application_operations(retry_at,lease_until)
  WHERE status IN ('queued','running');
CREATE UNIQUE INDEX ux_publishing_operation ON public.identity_application_operations(draft_id)
  WHERE status IN ('queued','running');
CREATE INDEX ix_publishing_latest ON public.identity_application_operations(draft_id,requested_at DESC);
