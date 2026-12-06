-- 0006: A10 safety resource directory (docs 29, 31, 55; gap C56 rest).
-- Each saved version of the whole directory is a new immutable revision
-- (entries + hash). An editor writes it, independent reviewers (clinical,
-- plus locale per language present) approve the exact hash, a publisher
-- publishes it with step-up; the live revision is carried in every signed
-- catalog release (`safetyDirectory`). No entry is ever approved here
-- without a reviewer: crisis contacts stay pending until verified (doc 55).
CREATE TABLE safety_directory(
  revision integer PRIMARY KEY CHECK (revision > 0),
  entries jsonb NOT NULL CHECK (jsonb_typeof(entries) = 'array' AND jsonb_array_length(entries) <= 500),
  content_hash text NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
  author_id uuid NOT NULL REFERENCES admin_identity,
  status text NOT NULL CHECK (status IN ('draft','submitted','in_review','approved','rejected','published','superseded')),
  created_at timestamptz NOT NULL DEFAULT now(),
  published_at timestamptz,
  publisher_id uuid REFERENCES admin_identity,
  CHECK ((status = 'published') <= (published_at IS NOT NULL))
);
CREATE UNIQUE INDEX safety_directory_one_live ON safety_directory((true)) WHERE status = 'published';

-- Entries never change after insert; only the workflow status moves.
CREATE FUNCTION safety_directory_frozen() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP = 'DELETE' OR NEW.entries IS DISTINCT FROM OLD.entries
     OR NEW.content_hash IS DISTINCT FROM OLD.content_hash
     OR NEW.author_id IS DISTINCT FROM OLD.author_id
     OR NEW.revision IS DISTINCT FROM OLD.revision THEN
    RAISE EXCEPTION 'safety directory revisions are immutable' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER safety_directory_immutable BEFORE UPDATE OR DELETE ON safety_directory
  FOR EACH ROW EXECUTE FUNCTION safety_directory_frozen();

CREATE TABLE safety_directory_review(
  id uuid PRIMARY KEY,
  revision integer NOT NULL REFERENCES safety_directory,
  content_hash text NOT NULL,
  reviewer_id uuid NOT NULL REFERENCES admin_identity,
  kind text NOT NULL CHECK (kind IN ('clinical','locale')),
  locale text NOT NULL CHECK (locale IN ('*','ru','kk','en')),
  decision text NOT NULL CHECK (decision IN ('approve','reject')),
  reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  CHECK ((kind = 'locale') = (locale <> '*')),
  UNIQUE (revision, content_hash, reviewer_id, kind, locale)
);
CREATE TRIGGER safety_directory_review_immutable BEFORE UPDATE OR DELETE ON safety_directory_review
  FOR EACH ROW EXECUTE FUNCTION admin_audit_immutable();

REVOKE ALL ON FUNCTION safety_directory_frozen() FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON safety_directory TO mfa_runtime;
GRANT SELECT, INSERT ON safety_directory_review TO mfa_runtime;
