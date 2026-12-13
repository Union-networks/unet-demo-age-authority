CREATE TABLE IF NOT EXISTS age_subjects (
  account_id text PRIMARY KEY REFERENCES unet_service_accounts_v2(scoped_user_id),
  reference uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  synthetic_birth_date date,
  enabled boolean NOT NULL DEFAULT false,
  lock_marker boolean NOT NULL DEFAULT false,
  revision integer NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS age_bindings (
  request_id text PRIMARY KEY REFERENCES unet_attestation_requests_v2,
  subject_revision integer NOT NULL,
  policy_digest text NOT NULL,
  valid_until bigint NOT NULL
);
CREATE TABLE IF NOT EXISTS age_revocations (
  request_id text PRIMARY KEY REFERENCES unet_attestation_requests_v2,
  signed_operation jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz
);
CREATE TABLE IF NOT EXISTS age_control_nonces (
  digest text PRIMARY KEY, expires_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS unet_official_broadcasts_v2 (
  idempotency_key text PRIMARY KEY,
  status text NOT NULL CHECK(status IN ('processing','completed','failed')),
  outcomes jsonb, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);

-- A demo declaration is a fixed synthetic age, never a stored user-entered date.
ALTER TABLE age_subjects ADD COLUMN IF NOT EXISTS declared_demo_age smallint
  CHECK (declared_demo_age BETWEEN 18 AND 125 AND synthetic_birth_date IS NULL);

-- Changing the source invalidates the old decision, even if the user remains an adult.
CREATE OR REPLACE FUNCTION age_source_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.synthetic_birth_date,NEW.enabled,NEW.declared_demo_age)
     IS DISTINCT FROM (OLD.synthetic_birth_date,OLD.enabled,OLD.declared_demo_age) THEN
    NEW.revision := OLD.revision + 1;
    INSERT INTO public.age_revocations(request_id)
      SELECT request_id FROM public.unet_attestation_requests_v2 WHERE service_account_ref=OLD.account_id
      AND state IN ('ready','delivered') ON CONFLICT DO NOTHING;
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS age_source_guard ON age_subjects;
CREATE TRIGGER age_source_guard BEFORE UPDATE ON age_subjects
  FOR EACH ROW EXECUTE FUNCTION age_source_changed();

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO age_runtime;
GRANT SELECT, INSERT, UPDATE ON unet_service_accounts_v2, unet_direct_login_challenges_v2,
  unet_account_retirement_jobs_v2, unet_official_inboxes_v2, unet_official_broadcasts_v2,
  unet_attestation_requests_v2, unet_issuer_operation_lanes_v2, unet_issuance_recovery_v2,
  age_revocations TO age_runtime;
GRANT DELETE ON unet_direct_login_challenges_v2 TO age_runtime;
GRANT SELECT, INSERT ON age_bindings TO age_runtime;
GRANT SELECT, INSERT, DELETE ON age_control_nonces TO age_runtime;
-- No direct source writes. The only self-service transition is a pristine demo subject.
GRANT SELECT, INSERT(account_id), UPDATE(lock_marker) ON age_subjects TO age_runtime;

CREATE OR REPLACE FUNCTION public.declare_demo_age(subject_id text, declared integer)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF declared IS NULL OR declared NOT BETWEEN 18 AND 125 THEN RETURN false; END IF;
  PERFORM 1 FROM public.unet_service_accounts_v2
    WHERE scoped_user_id=subject_id AND status='active' FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;
  UPDATE public.age_subjects SET declared_demo_age=declared,enabled=true
    WHERE account_id=subject_id AND revision=1 AND NOT enabled
    AND synthetic_birth_date IS NULL AND declared_demo_age IS NULL
    AND NOT EXISTS (SELECT FROM public.unet_attestation_requests_v2 WHERE service_account_ref=subject_id);
  RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION public.declare_demo_age(text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.declare_demo_age(text,integer) TO age_runtime;

CREATE OR REPLACE FUNCTION age_purge_retired() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  UPDATE public.age_subjects SET enabled=false,synthetic_birth_date=NULL,declared_demo_age=NULL,reference=gen_random_uuid()
    WHERE account_id=NEW.scoped_user_id;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION age_purge_retired() FROM PUBLIC;
DROP TRIGGER IF EXISTS age_retire_guard ON unet_service_accounts_v2;
CREATE TRIGGER age_retire_guard AFTER UPDATE OF status ON unet_service_accounts_v2
  FOR EACH ROW WHEN (OLD.status='active' AND NEW.status='retired') EXECUTE FUNCTION age_purge_retired();
