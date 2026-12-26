-- Run as deployer after draining all legacy signal writers and Publisher.
-- Keep both routes fenced until this transaction commits and only guarded Hosts serve traffic.
BEGIN;
SET LOCAL lock_timeout = '5s';
-- Draining is mandatory. Do not block unrelated account_audit inserts during the scan.
SET LOCAL statement_timeout = '2min';
LOCK TABLE identity_signal_budget, identity_signal_receipts IN SHARE ROW EXCLUSIVE MODE;

WITH registered AS (
    SELECT product FROM identity_client_registrations
    UNION SELECT product FROM identity_products
    UNION SELECT product FROM identity_signal_receipts
)
INSERT INTO identity_signal_budget(product,slot)
SELECT product,(SELECT coalesce(max(slot),0) FROM identity_signal_budget)+row_number() OVER (ORDER BY product)
FROM registered r WHERE NOT EXISTS (SELECT FROM identity_signal_budget b WHERE b.product=r.product);

WITH used AS (
    SELECT product, count(*) FILTER (WHERE signal_type='LinkEstablished') AS links,
        count(*) FILTER (WHERE signal_type='ProtectedBusinessHistoryEstablished') AS protections,
        count(*) FILTER (WHERE signal_type='ApplicationDisconnect') AS disconnects,
        count(*) FILTER (WHERE signal_type='ReviewStatus') AS reviews
    FROM identity_signal_receipts GROUP BY product
)
UPDATE identity_signal_budget b SET links=greatest(b.links,u.links), protections=greatest(b.protections,u.protections),
    disconnects=greatest(b.disconnects,u.disconnects), reviews=greatest(b.reviews,u.reviews)
FROM used u WHERE u.product=b.product;

WITH refused AS (
    SELECT split_part(outcome,':',2) AS product, count(*) AS denials
    FROM account_audit WHERE method='signal' AND split_part(outcome,':',1) IN ('denied','conflict')
    GROUP BY 1
)
UPDATE identity_signal_budget b SET denials=greatest(b.denials,r.denials)
FROM refused r WHERE b.product=r.product;

DO $guard$
BEGIN
    IF EXISTS (SELECT FROM identity_signal_budget WHERE links>=link_limit OR protections>=protection_limit
        OR disconnects>=disconnect_limit OR reviews>=review_limit OR denials>=denial_limit) THEN
        RAISE EXCEPTION 'Signal allocation exhausted. Keep writes fenced and review allocations before cutover.';
    END IF;
END $guard$;
COMMIT;
