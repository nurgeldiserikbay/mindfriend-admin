-- 0005: INF07/ADR-30 detached signing. In production the admin service holds
-- no private content key: a publish, retire, revoke or reissue writes the
-- next release body here, unsigned. The key holder signs the exact bytes
-- offline; the accepted signature copies the row into catalog_release under
-- the same sequence. Only the newest pending body can be signed; older ones
-- are superseded and stay as evidence. Rows never change.
CREATE TABLE catalog_release_pending(
  sequence bigint PRIMARY KEY CHECK (sequence > 0),
  body text NOT NULL,
  key_id text NOT NULL CHECK (key_id ~ '^[a-z0-9-]{1,64}$'),
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  CHECK (expires_at > issued_at)
);
CREATE TRIGGER catalog_release_pending_no_change BEFORE UPDATE OR DELETE ON catalog_release_pending
  FOR EACH ROW EXECUTE FUNCTION admin_audit_immutable();
GRANT SELECT, INSERT ON catalog_release_pending TO mfa_runtime;
