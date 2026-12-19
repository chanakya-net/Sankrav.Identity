-- Parameterized least-privilege PostgreSQL role bootstrap for Sankrav Identity.
-- Supply passwords via psql variables (-v deployer_password=... -v host_password=... -v worker_password=... -v ops_password=...).

SELECT set_config('sankrav.deployer_pw', :'deployer_password', false);
SELECT set_config('sankrav.host_pw', :'host_password', false);
SELECT set_config('sankrav.worker_pw', :'worker_password', false);
SELECT set_config('sankrav.ops_pw', :'ops_password', false);

DO $$
DECLARE
    deployer_pw text := current_setting('sankrav.deployer_pw');
    host_pw text := current_setting('sankrav.host_pw');
    worker_pw text := current_setting('sankrav.worker_pw');
    ops_pw text := current_setting('sankrav.ops_pw');
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identity_deployer') THEN
        EXECUTE format('CREATE ROLE identity_deployer LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', deployer_pw);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identity_host_runtime') THEN
        EXECUTE format('CREATE ROLE identity_host_runtime LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', host_pw);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identity_worker_runtime') THEN
        EXECUTE format('CREATE ROLE identity_worker_runtime LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', worker_pw);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identity_readonly_ops') THEN
        EXECUTE format('CREATE ROLE identity_readonly_ops LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', ops_pw);
    END IF;

    EXECUTE format(
        'GRANT CONNECT ON DATABASE %I TO identity_deployer, identity_host_runtime, identity_worker_runtime, identity_readonly_ops',
        current_database());
    IF current_database() <> 'postgres' THEN
        EXECUTE format('ALTER DATABASE %I OWNER TO identity_deployer', current_database());
    END IF;
END
$$;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT ALL ON SCHEMA public TO identity_deployer;
