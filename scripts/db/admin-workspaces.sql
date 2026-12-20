-- Apply after scripts/db/admin.sql. Store no secret or request payload in an operation receipt.
BEGIN;
CREATE TABLE IF NOT EXISTS admin.platform_operation (
  id uuid PRIMARY KEY,
  operator_name text NOT NULL,
  request_hash bytea NOT NULL,
  recorded timestamptz NOT NULL DEFAULT clock_timestamp()
);
GRANT INSERT, SELECT ON admin.platform_operation TO identity_admin_runtime;
COMMIT;
