-- 0003: signed catalog releases (ADR-14, docs 17, 29, 33 SEC07).
-- Each publish, retire or revoke writes the next release in the same
-- transaction: the exact signed bytes, the key id and a strictly increasing
-- sequence that clients use to refuse rollback.
CREATE TABLE catalog_release(
  sequence bigint PRIMARY KEY CHECK (sequence > 0),
  body text NOT NULL,
  signature text NOT NULL CHECK (signature ~ '^[A-Za-z0-9_-]{86}$'),
  key_id text NOT NULL CHECK (key_id ~ '^[a-z0-9-]{1,64}$'),
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  CHECK (expires_at > issued_at)
);
CREATE TRIGGER catalog_release_no_change BEFORE UPDATE OR DELETE ON catalog_release
  FOR EACH ROW EXECUTE FUNCTION admin_audit_immutable();
GRANT SELECT, INSERT ON catalog_release TO mfa_runtime;
