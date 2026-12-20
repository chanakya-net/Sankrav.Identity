-- Deployment-only import of opaque references from the independent evidence vault and delivery provider.
-- Use psql -X as identity_deployer. Never put actual evidence, contact details or message bodies in these variables.
\set ON_ERROR_STOP on
\if :{?destination}
\else
  \set destination '00000000-0000-0000-0000-000000000000'
\endif
BEGIN;
SET LOCAL lock_timeout='5s';
SET LOCAL statement_timeout='15s';
SELECT current_database()=:'database' AND current_user='identity_deployer'
    AND :'environment' IN ('Local','Test','Staging','Production') AND :'version'::bigint>0
    AND :'reference'::uuid<>'00000000-0000-0000-0000-000000000000'
    AND :'operation' IN ('identity','retention','product','authorize','delivered','failed') AS allowed
\gset
\if :allowed
\else
  ROLLBACK;
  SELECT 1/0 AS invalid_attestation_context;
\endif

-- Same order as activation. A waiting command must check both versions again.
SELECT u."Id" IS NOT NULL AS locked FROM public."AspNetUsers" u
JOIN public.identity_cases c ON c.actor=u."Id" WHERE c.id=:'case'::uuid FOR UPDATE OF u
\gset
SELECT version=:'version'::bigint AS current_version FROM public.identity_cases
WHERE id=:'case'::uuid FOR UPDATE
\gset
WITH target AS MATERIALIZED (
    SELECT c.* FROM public.identity_cases c JOIN public."AspNetUsers" u ON c.actor=u."Id"
    WHERE c.id=:'case'::uuid AND c.version=:'version'::bigint AND c.security_revision=u.security_revision
), evidence AS (
    INSERT INTO public.identity_case_evidence(case_id,reference,category,recorded)
    SELECT id,:'reference'::uuid,:'operation',clock_timestamp() FROM target
    WHERE state IN ('pending','review','blocked')
        AND (:'operation'='product' OR (kind='lost_factor' AND :'operation'='identity')
            OR (kind='closure' AND :'operation'='retention'))
    ON CONFLICT DO NOTHING RETURNING case_id
), approved AS MATERIALIZED (
    SELECT t.* FROM target t JOIN public.identity_case_decisions d
      ON d.case_id=t.id AND d.version=t.version-1 AND d.decision='approve'
    WHERE t.state='approved'
), permit AS (
    INSERT INTO public.identity_case_authorizations(case_id,version,evidence_ref,authorized_at,expires_at)
    SELECT t.id,t.version-1,e.reference,statement_timestamp(),statement_timestamp()+interval '48 hours'
    FROM approved t JOIN public.identity_case_evidence e ON e.case_id=t.id AND e.reference=:'reference'::uuid
    JOIN public.identity_case_proposals p ON p.case_id=t.id AND p.version=t.version-1 AND e.recorded<=p.recorded
    WHERE :'operation'='authorize' AND e.category=CASE WHEN t.kind='lost_factor' THEN 'identity' ELSE 'retention' END
    ON CONFLICT DO NOTHING RETURNING case_id
), notice AS (
    UPDATE public.identity_case_notices n SET attempt_count=attempt_count+1,last_attempt=statement_timestamp(),
        evidence_ref=CASE WHEN :'operation'='delivered' THEN :'reference'::uuid END,
        evidence_at=CASE WHEN :'operation'='delivered' THEN statement_timestamp() END,
        due_at=CASE WHEN :'operation'='delivered' THEN statement_timestamp()+interval '24 hours' END
    FROM approved t JOIN public.account_contact x ON x.actor=t.actor AND x.state='verified' AND x.purpose='login'
    WHERE :'operation' IN ('delivered','failed') AND n.case_id=t.id AND n.version=t.version-1
        AND n.destination=:'destination'::uuid AND n.destination=x.id AND n.contact_revision=x.revision
        AND n.purpose=t.kind AND n.evidence_at IS NULL
        AND NOT EXISTS (SELECT FROM public.identity_case_notices WHERE evidence_ref=:'reference'::uuid)
    RETURNING n.case_id
), changed AS (
    SELECT * FROM evidence UNION ALL SELECT * FROM permit UNION ALL SELECT * FROM notice
), audit AS (
    INSERT INTO admin.audit(operator_name,action,detail,outcome)
    SELECT session_user,'case.attest.'||:'operation',
        concat_ws(' ',case_id,:'version'::bigint,:'reference'::uuid,:'environment'),'recorded'
    FROM changed CROSS JOIN (SELECT pg_advisory_xact_lock(7412631085432)) barrier
    RETURNING position
)
SELECT count(*)=1 AS recorded FROM audit
\gset
\if :recorded
  COMMIT;
  \echo Case attestation recorded.
\else
  ROLLBACK;
  SELECT 1/0 AS stale_or_ineligible_case_attestation;
\endif
