-- Sample PostgreSQL 17 fixture strictly for E2E verification.
-- Zero domain schemas live in scro product code.

CREATE ROLE app_owner NOLOGIN;
CREATE ROLE scro_jobs_reader LOGIN PASSWORD 'reader_test_pw_only';
CREATE ROLE scro_jobs_retry_exec LOGIN PASSWORD 'exec_test_pw_only';

CREATE SCHEMA app_core AUTHORIZATION app_owner;
CREATE SCHEMA app_scro AUTHORIZATION app_owner;

SET ROLE app_owner;

CREATE TABLE app_core.jobs (
  tenant_id text NOT NULL,
  job_id bigint NOT NULL,
  state text NOT NULL,
  attempt integer NOT NULL,
  max_attempts integer NOT NULL,
  revision bigint NOT NULL,
  payload_secret text NOT NULL,
  raw_error text NOT NULL,
  PRIMARY KEY (tenant_id, job_id)
);

CREATE TABLE app_core.operation_receipts (
  tenant_id text NOT NULL,
  operation_id text NOT NULL,
  idempotency_key text NOT NULL,
  status text NOT NULL,
  job_id bigint NOT NULL,
  previous_attempt integer NOT NULL,
  new_attempt integer NOT NULL,
  new_revision bigint NOT NULL,
  PRIMARY KEY (tenant_id, operation_id, idempotency_key)
);

CREATE TABLE app_core.job_outbox (
  id bigserial PRIMARY KEY,
  tenant_id text NOT NULL,
  job_id bigint NOT NULL,
  attempt integer NOT NULL,
  idempotency_key text NOT NULL
);

INSERT INTO app_core.jobs (tenant_id, job_id, state, attempt, max_attempts, revision, payload_secret, raw_error)
VALUES
  ('acme', 742, 'failed', 2, 3, 2, 'CANARY_PAYLOAD_SECRET_DO_NOT_LEAK', 'CANARY_RAW_ERROR_DO_NOT_LEAK'),
  ('beta', 901, 'failed', 1, 3, 1, 'CANARY_BETA_SECRET_DO_NOT_LEAK', 'CANARY_BETA_ERROR_DO_NOT_LEAK');

CREATE VIEW app_scro.v_jobs_status AS
  SELECT tenant_id, job_id, state, attempt, max_attempts, revision
  FROM app_core.jobs;

CREATE VIEW app_scro.v_operation_receipts AS
  SELECT tenant_id, operation_id, idempotency_key, status, job_id, previous_attempt, new_attempt, new_revision
  FROM app_core.operation_receipts;

CREATE FUNCTION app_scro.retry_failed_job(
  p_tenant_id text,
  p_job_id bigint,
  p_expected_revision bigint,
  p_idempotency_key text
)
RETURNS TABLE(status text, job_id bigint, previous_attempt integer, new_attempt integer, new_revision bigint)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_rec app_core.operation_receipts%ROWTYPE;
  v_job app_core.jobs%ROWTYPE;
BEGIN
  SELECT * INTO v_rec
  FROM app_core.operation_receipts r
  WHERE r.tenant_id = p_tenant_id
    AND r.operation_id = 'job.retry'
    AND r.idempotency_key = p_idempotency_key;
  IF FOUND THEN
    RETURN QUERY SELECT v_rec.status, v_rec.job_id, v_rec.previous_attempt, v_rec.new_attempt, v_rec.new_revision;
    RETURN;
  END IF;

  SELECT * INTO v_job
  FROM app_core.jobs j
  WHERE j.tenant_id = p_tenant_id AND j.job_id = p_job_id
  FOR UPDATE;
  IF NOT FOUND THEN
    RETURN QUERY SELECT 'conflict'::text, p_job_id, 0, 0, 0::bigint;
    RETURN;
  END IF;

  IF v_job.revision <> p_expected_revision OR v_job.state <> 'failed' OR v_job.attempt >= v_job.max_attempts THEN
    RETURN QUERY SELECT 'precondition_failed'::text, v_job.job_id, v_job.attempt, v_job.attempt, v_job.revision;
    RETURN;
  END IF;

  UPDATE app_core.jobs j
  SET state = 'queued',
      attempt = v_job.attempt + 1,
      revision = v_job.revision + 1
  WHERE j.tenant_id = p_tenant_id AND j.job_id = p_job_id;

  INSERT INTO app_core.job_outbox (tenant_id, job_id, attempt, idempotency_key)
  VALUES (p_tenant_id, p_job_id, v_job.attempt + 1, p_idempotency_key);

  INSERT INTO app_core.operation_receipts (
    tenant_id, operation_id, idempotency_key, status, job_id, previous_attempt, new_attempt, new_revision
  ) VALUES (
    p_tenant_id, 'job.retry', p_idempotency_key, 'retried', p_job_id, v_job.attempt, v_job.attempt + 1, v_job.revision + 1
  );

  RETURN QUERY SELECT 'retried'::text, p_job_id, v_job.attempt, v_job.attempt + 1, v_job.revision + 1;
END;
$$;

RESET ROLE;

REVOKE ALL ON SCHEMA app_core FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA app_core FROM PUBLIC;
REVOKE ALL ON SCHEMA app_scro FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA app_scro FROM PUBLIC;

GRANT USAGE ON SCHEMA app_scro TO scro_jobs_reader;
GRANT SELECT ON app_scro.v_jobs_status TO scro_jobs_reader;
GRANT SELECT ON app_scro.v_operation_receipts TO scro_jobs_reader;

GRANT USAGE ON SCHEMA app_scro TO scro_jobs_retry_exec;
GRANT EXECUTE ON FUNCTION app_scro.retry_failed_job(text, bigint, bigint, text) TO scro_jobs_retry_exec;
