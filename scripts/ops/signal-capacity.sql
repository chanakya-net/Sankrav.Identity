-- Read-only monitoring query for identity_readonly_ops. Retain snapshots to forecast exhaustion.
SELECT product, category, used, allocation,
    round(100.0 * used / nullif(allocation,0), 2) AS percent_used,
    CASE WHEN used >= allocation THEN 'suspended'
         WHEN used * 100 >= allocation * 95 THEN 'critical'
         WHEN used * 100 >= allocation * 85 THEN 'urgent'
         WHEN used * 100 >= allocation * 70 THEN 'warning'
         ELSE 'normal' END AS severity
FROM public.identity_signal_budget
CROSS JOIN LATERAL (VALUES
    ('links',links,link_limit), ('protection',protections,protection_limit),
    ('disconnect',disconnects,disconnect_limit), ('review',reviews,review_limit),
    ('denial',denials,denial_limit)
) AS buckets(category,used,allocation)
ORDER BY slot,category;
