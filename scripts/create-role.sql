-- Run once, only in your new demo database as its owner.
-- The result contains the new password. Do not share the result or screenshot it.
BEGIN;
DO $$
DECLARE secret text := replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '');
BEGIN
  IF current_database() <> 'demo-age-authority' THEN RAISE EXCEPTION 'Wrong database'; END IF;
  IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='age_runtime') THEN RAISE EXCEPTION 'Role already exists; not rotating'; END IF;
  EXECUTE format('CREATE ROLE age_runtime LOGIN PASSWORD %L', secret);
  PERFORM set_config('age.generated',secret,true);
END $$;
GRANT CONNECT ON DATABASE "demo-age-authority" TO age_runtime;
SELECT current_setting('age.generated') AS private_runtime_password;
COMMIT;
