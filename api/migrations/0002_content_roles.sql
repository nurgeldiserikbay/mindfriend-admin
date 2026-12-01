-- 0002: role proposals, reviewer qualifications, content drafts with
-- independent reviews and publication, support tickets (docs 17, 24, 29, 31).

-- Role changes need a proposer and a second approver, neither the target
-- (AA10, ADM05). Reason text is staff-written, not user data.
CREATE TABLE role_proposal(
  id uuid PRIMARY KEY,
  target_id uuid NOT NULL REFERENCES admin_identity,
  proposer_id uuid NOT NULL REFERENCES admin_identity,
  approver_id uuid REFERENCES admin_identity,
  role text NOT NULL CHECK (role IN ('editor','reviewer','publisher','security_admin','auditor','support')),
  action text NOT NULL CHECK (action IN ('grant','revoke')),
  reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
  status text NOT NULL CHECK (status IN ('pending','approved','rejected','expired')),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  decided_at timestamptz,
  CHECK (target_id <> proposer_id),
  CHECK (approver_id IS NULL OR (approver_id <> proposer_id AND approver_id <> target_id)),
  CHECK (status <> 'approved' OR approver_id IS NOT NULL)
);
CREATE UNIQUE INDEX role_proposal_open ON role_proposal(target_id, role) WHERE status = 'pending';

-- Doc 31 "assigned review type": clinical and license are locale-free,
-- locale review is per locale (gap C53).
CREATE TABLE reviewer_qualification(
  admin_id uuid NOT NULL REFERENCES admin_identity,
  kind text NOT NULL CHECK (kind IN ('clinical','license','locale')),
  locale text NOT NULL DEFAULT '*' CHECK (locale IN ('*','ru','kk','en')),
  granted_by uuid NOT NULL REFERENCES admin_identity,
  granted_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (admin_id, kind, locale),
  CHECK ((kind = 'locale') = (locale <> '*')),
  CHECK (granted_by <> admin_id)
);

CREATE TABLE content_draft(
  id uuid PRIMARY KEY,
  program_id text NOT NULL CHECK (program_id ~ '^[A-Z0-9_-]{1,32}$'),
  locale text NOT NULL CHECK (locale IN ('ru','kk','en')),
  revision integer NOT NULL CHECK (revision > 0),
  content_hash text NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
  title text NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
  card_ids text[] NOT NULL CHECK (cardinality(card_ids) <= 100),
  author_id uuid NOT NULL REFERENCES admin_identity,
  status text NOT NULL CHECK (status IN ('draft','submitted','in_review','approved','rejected','published','retired','revoked')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX content_draft_program ON content_draft(program_id, locale);

-- Reviews bind to the exact revision and hash they saw (ADM02).
CREATE TABLE draft_review(
  id uuid PRIMARY KEY,
  draft_id uuid NOT NULL REFERENCES content_draft,
  revision integer NOT NULL,
  content_hash text NOT NULL,
  reviewer_id uuid NOT NULL REFERENCES admin_identity,
  kind text NOT NULL CHECK (kind IN ('clinical','license','locale')),
  decision text NOT NULL CHECK (decision IN ('approve','reject')),
  reason text NOT NULL CHECK (length(reason) <= 2000),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL
);
CREATE INDEX draft_review_draft ON draft_review(draft_id, revision);

CREATE TABLE draft_event(
  id uuid PRIMARY KEY,
  draft_id uuid NOT NULL REFERENCES content_draft,
  actor_id uuid NOT NULL REFERENCES admin_identity,
  action text NOT NULL CHECK (action IN ('create','edit','submit','review','publish','revoke','retire')),
  revision integer NOT NULL,
  content_hash text NOT NULL,
  reason text CHECK (length(reason) <= 2000),
  created_at timestamptz NOT NULL DEFAULT now()
);

-- A revoked publication can never be published again (ADM04).
CREATE TABLE publication(
  id uuid PRIMARY KEY,
  draft_id uuid NOT NULL UNIQUE REFERENCES content_draft,
  program_id text NOT NULL,
  locale text NOT NULL,
  revision integer NOT NULL,
  content_hash text NOT NULL,
  publisher_id uuid NOT NULL REFERENCES admin_identity,
  manifest_hash text NOT NULL CHECK (manifest_hash ~ '^[0-9a-f]{64}$'),
  published_at timestamptz NOT NULL DEFAULT now(),
  retired_at timestamptz,
  revoked_at timestamptz
);

-- Support sees only assigned, user-initiated tickets with minimal metadata
-- (doc 31, PERM07). Intake from the user API is not specified yet (gap C55).
CREATE TABLE support_ticket(
  id uuid PRIMARY KEY,
  status text NOT NULL CHECK (status IN ('open','closed')),
  subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 200),
  assigned_to uuid REFERENCES admin_identity,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE ticket_reply(
  id uuid PRIMARY KEY,
  ticket_id uuid NOT NULL REFERENCES support_ticket,
  author_id uuid NOT NULL REFERENCES admin_identity,
  message text NOT NULL CHECK (length(message) BETWEEN 1 AND 2000),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TRIGGER draft_event_no_change BEFORE UPDATE OR DELETE ON draft_event
  FOR EACH ROW EXECUTE FUNCTION admin_audit_immutable();
CREATE TRIGGER draft_review_no_change BEFORE UPDATE OR DELETE ON draft_review
  FOR EACH ROW EXECUTE FUNCTION admin_audit_immutable();

GRANT SELECT, INSERT, UPDATE ON role_proposal, content_draft, publication, support_ticket TO mfa_runtime;
GRANT SELECT, INSERT, DELETE ON reviewer_qualification TO mfa_runtime;
GRANT SELECT, INSERT ON draft_review, draft_event, ticket_reply TO mfa_runtime;
