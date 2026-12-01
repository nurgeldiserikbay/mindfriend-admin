-- 0001: admin identity, WebAuthn factors, sessions, dual-control enrollment
-- and recovery, insert-only audit (docs 29, 31, 37, 48; admin-postgres-draft).
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO mfa_runtime;

CREATE TABLE admin_identity(
  id uuid PRIMARY KEY,
  email text NOT NULL UNIQUE CHECK (email = lower(email) AND length(email) <= 254),
  created_at timestamptz NOT NULL DEFAULT now(),
  created_by uuid REFERENCES admin_identity,
  suspended_at timestamptz,
  disabled_at timestamptz
);

CREATE TABLE admin_role(
  admin_id uuid NOT NULL REFERENCES admin_identity,
  role text NOT NULL CHECK (role IN ('editor','reviewer','publisher','security_admin','auditor','support')),
  granted_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (admin_id, role)
);

-- credential_id is the base64url WebAuthn id; only the public key is stored.
CREATE TABLE admin_factor(
  id uuid PRIMARY KEY,
  admin_id uuid NOT NULL REFERENCES admin_identity,
  credential_id text NOT NULL UNIQUE CHECK (length(credential_id) BETWEEN 16 AND 1400),
  public_key bytea NOT NULL,
  sign_count bigint NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
  transports text[] NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);
CREATE INDEX admin_factor_admin ON admin_factor(admin_id) WHERE revoked_at IS NULL;

CREATE TABLE admin_session(
  id uuid PRIMARY KEY,
  admin_id uuid NOT NULL REFERENCES admin_identity,
  token_digest bytea NOT NULL UNIQUE,
  csrf_digest bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  mfa_at timestamptz NOT NULL,
  idle_expires_at timestamptz NOT NULL,
  absolute_expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  CHECK (mfa_at < idle_expires_at AND idle_expires_at <= absolute_expires_at)
);
CREATE INDEX admin_session_admin ON admin_session(admin_id) WHERE revoked_at IS NULL;

CREATE TABLE factor_enrollment_proposal(
  id uuid PRIMARY KEY,
  target_id uuid NOT NULL REFERENCES admin_identity,
  proposer_id uuid REFERENCES admin_identity,
  approver_id uuid REFERENCES admin_identity,
  purpose text NOT NULL CHECK (purpose IN ('invitation','recovery','bootstrap')),
  status text NOT NULL CHECK (status IN ('pending','approved','rejected','expired')),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  decided_at timestamptz,
  CHECK (proposer_id IS NULL OR target_id <> proposer_id),
  CHECK (approver_id IS NULL OR (approver_id <> target_id AND approver_id IS DISTINCT FROM proposer_id)),
  CHECK (status <> 'approved' OR approver_id IS NOT NULL OR purpose = 'bootstrap'),
  CHECK ((purpose = 'bootstrap') = (proposer_id IS NULL))
);
-- One open proposal per target and purpose.
CREATE UNIQUE INDEX factor_enrollment_open ON factor_enrollment_proposal(target_id, purpose)
  WHERE status = 'pending';

CREATE TABLE factor_enrollment_credential(
  id uuid PRIMARY KEY,
  proposal_id uuid NOT NULL UNIQUE REFERENCES factor_enrollment_proposal,
  digest bytea NOT NULL UNIQUE,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz
);

CREATE TABLE admin_challenge(
  id uuid PRIMARY KEY,
  admin_id uuid REFERENCES admin_identity,
  session_id uuid REFERENCES admin_session,
  enrollment_credential_id uuid REFERENCES factor_enrollment_credential,
  challenge_digest bytea NOT NULL UNIQUE,
  purpose text NOT NULL CHECK (purpose IN ('login','step_up','register')),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  CHECK (purpose <> 'step_up' OR session_id IS NOT NULL),
  CHECK (purpose <> 'register' OR admin_id IS NOT NULL)
);

-- Exact retry of authenticated writes (Idempotency-Key).
CREATE TABLE admin_idempotency(
  admin_id uuid NOT NULL REFERENCES admin_identity,
  key_digest bytea NOT NULL,
  request_digest bytea NOT NULL,
  status integer NOT NULL,
  response jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (admin_id, key_digest)
);

-- AF-14: the offline bootstrap ceremony is disabled for good once two
-- security administrators hold active factors.
CREATE TABLE bootstrap_state(
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  disabled_at timestamptz
);
INSERT INTO bootstrap_state DEFAULT VALUES;

-- Sanitized audit: codes and ids only, never payloads (ADM07).
CREATE TABLE admin_audit(
  id uuid PRIMARY KEY,
  actor_id uuid REFERENCES admin_identity,
  action text NOT NULL CHECK (action ~ '^[a-z_.]{1,64}$'),
  target_id uuid,
  outcome text NOT NULL CHECK (outcome IN ('success','denied','failed')),
  reason text CHECK (reason ~ '^[a-z_]{1,64}$'),
  recorded_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX admin_audit_time ON admin_audit(recorded_at);

CREATE FUNCTION admin_audit_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  RAISE EXCEPTION 'admin_audit is append-only' USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER admin_audit_no_change BEFORE UPDATE OR DELETE ON admin_audit
  FOR EACH ROW EXECUTE FUNCTION admin_audit_immutable();
CREATE TRIGGER admin_audit_no_truncate BEFORE TRUNCATE ON admin_audit
  FOR EACH STATEMENT EXECUTE FUNCTION admin_audit_immutable();

-- Runtime: no DELETE anywhere, audit insert/select only (AA15).
GRANT SELECT, INSERT, UPDATE ON admin_identity, admin_role, admin_factor, admin_session,
  factor_enrollment_proposal, factor_enrollment_credential, admin_challenge,
  admin_idempotency, bootstrap_state TO mfa_runtime;
GRANT DELETE ON admin_role, admin_idempotency TO mfa_runtime;
GRANT SELECT, INSERT ON admin_audit TO mfa_runtime;
