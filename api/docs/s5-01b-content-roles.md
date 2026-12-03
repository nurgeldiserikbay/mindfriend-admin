# S5-01b Roles, content workflow, audit, support

Docs: 17, 24, 29, 31. Migration `0002_content_roles.sql`.

## Roles (doc 31)

- `POST /admins/{id}/role-proposals` and `POST /role-proposals/{id}/approve`:
  security admins with fresh step-up; nobody proposes for themselves
  (AA10, PERM06); the approver is neither proposer nor target. Approval
  revokes the target's sessions. Proposals expire (24 h, proposed).
- `GET /approvals` (C62): pending, unexpired role, invitation and recovery
  proposals the caller may approve, for security admins. The caller's own
  proposals and those about the caller are left out; no credentials. The
  web "Ожидают одобрения" list approves from it, so ids are not passed out
  of band.
- At least two usable security admins always remain (AA14): role revocation
  and suspension are serialized and refused below that.
- `POST /admins/{id}/suspend` (doc 48 suspected compromise): immediate,
  revokes sessions; restoration is not built (needs dual control).
- `POST /admins/{id}/qualifications`: reviewer qualification per review
  type; locale review per locale.
- Separation-of-duties refusals are audited as `denied` with a reason code.

## Content (doc 29)

Draft -> submitted -> in_review -> approved/rejected -> published ->
retired/revoked. Every write takes `Idempotency-Key`; the stored result is
returned for an exact retry; reuse with another body is 422.

- Edit (`PATCH`, `If-Match: <hash>`) bumps the revision and hash and returns
  the draft to `draft`; reviews bind to revision and hash, so every earlier
  approval stops counting (ADM02). Published, retired and revoked content is
  immutable.
- Review: reviewer role, qualification for the kind (and locale), never the
  author even with several roles (ADM01, PERM02), once per kind and revision.
  A rejection moves to `rejected`; all three current approvals move to
  `approved`.
- Publish: publisher with fresh step-up, independent of author and
  reviewers, all three approvals current and unexpired (ADM03; 180-day
  expiry proposed). Serialized per program and locale; a repeat or a
  concurrent publish returns the same publication (ADM10). The previous live
  publication of that program and locale is retired. The manifest hash is
  recorded; signing is S5-02.
- Revoke (publisher or security admin, step-up) is final: revoked content
  can never be published or edited again (ADM04).
- Draft events and reviews are append-only.

## Operations

- `GET /audit` (auditor, security admin): id, actor, action, outcome, time
  only (PERM08). Auditors have no write endpoint (ADM13).
- `GET /tickets`, `POST /tickets/{id}/replies` (support): assigned tickets
  only; another agent's ticket answers 404 (PERM07).
- `GET /health` (every role): aggregate status only.
- No endpoint reads journals or progress, controls restrictions, exports user
  data or impersonates (ADM08, ADM09, ADM14; tested as 404).

Tests: PERM01 matrix (21 actions x 6 roles), workflow, roles. 196 tests in total.

## Not in this slice

ADM11 (safety resource expiry blocks release) and signed manifests and
revocations (ADM12 propagation to clients) are S5-02. Ticket intake from the
user API is unspecified.

## Contract gaps

- C52 `GET /drafts/{id}` (full draft with current reviews), `GET /admins`,
  `POST /admins/{id}/suspend` are not in admin OpenAPI 0.3.
- C53 Reviewer qualification per review type and locale has no table or API
  in the contract (doc 31 "assigned review type").
- C54 Admin restoration after suspension needs a dual-control operation.
- C55 Support ticket intake from the user API is not specified; tickets have
  no table in the reference DDL.
- C56 Card bodies decided 2026-12-03 (migration 0004): a draft is `title`
  plus `cards`, each with the app catalog fields (id, number, stage,
  methodId, title, instruction, completionArtifact, durationMin/Max,
  sourceIds), plain text only. The hash covers every field; the signed
  release package carries `cards`. The safety resource directory (A10) has
  no admin schema yet.
- C57 `GET /audit` `actorId` must be nullable (failed logins have no actor).
- C58 `revision_review` FK `(revision_id, content_hash)` cannot coexist with
  in-place revision bumps; reviews store revision and hash and are matched
  against the current ones.
