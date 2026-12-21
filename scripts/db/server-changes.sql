-- Additive rollout. Pending single-origin requests retain their original MFA intent.
BEGIN;
ALTER TABLE public.identity_workload_directory ADD COLUMN IF NOT EXISTS origin_ips text[] NOT NULL DEFAULT '{}';
ALTER TABLE admin.server_request
    ADD COLUMN IF NOT EXISTS extra_origins text[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS is_change boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS origin_ips text[] NOT NULL DEFAULT '{}';
ALTER TABLE admin.server_review ADD COLUMN IF NOT EXISTS origin_ips text[] NOT NULL DEFAULT '{}';
GRANT INSERT (extra_origins,is_change) ON admin.server_request TO identity_admin_runtime;
GRANT INSERT (origin_ips) ON admin.server_review TO identity_admin_runtime;
DO $$
BEGIN
  IF EXISTS (SELECT FROM pg_roles WHERE rolname='identity_publisher') THEN
    GRANT UPDATE (origin_ips) ON admin.server_request TO identity_publisher;
  END IF;
END $$;
COMMIT;
