# S5-01a Admin identity, WebAuthn sessions, dual-control enrollment

Docs: 29, 31, 37, 48, ADR-04/05, `contracts/admin-openapi.json` 0.3,
`contracts/admin-postgres-draft.sql`. Migration `0001_admin_identity.sql`.

## Boundaries

- Own database and logins: `mfa_migrator` (schema), `mfa_api` (runtime via
  `mfa_runtime`). The runtime has no DELETE on identities, factors, sessions
  or credentials and only INSERT/SELECT on `admin_audit`; a trigger makes the
  audit append-only even for the owner (AA15). No access to the user database.
- Only digests are stored for session tokens, CSRF tokens, challenges and
  enrollment credentials (HMAC with `ADMIN_DIGEST_KEY`); factors store the
  public key only.
- WebAuthn checks use `@simplewebauthn/server` 14: RP ID, origin, challenge,
  signature, user verification required, counter regression rejected.
  "none" attestation; no device attestation is relied on.

## Sessions (doc 37)

- `POST /auth/challenge` answers the same for unknown e-mail (no
  enumeration); `POST /auth/verify` consumes the challenge in its own
  transaction first, so failed and replayed assertions cannot reuse it (AA02).
- Cookie `__Host-admin_session`: HttpOnly, Secure, SameSite=Strict, Path=/.
  Every write needs `Origin == ADMIN_ORIGIN` and `X-CSRF-Token` (AA08).
- Idle 15 min sliding, absolute 8 h, step-up 5 min for invitations,
  recovery, factor changes and admin creation (proposed values; need
  security review). Step-up rotates the CSRF token.
- Suspended or disabled identities lose all sessions at once.
- Failed logins and denied privileged attempts are audited with reason
  codes only.

## Enrollment and recovery (doc 48)

- Bootstrap: `npm run bootstrap -- <email>` (offline ceremony) issues a
  single-use credential for an initial security admin. Closed for good once
  two security admins hold usable factors; outstanding bootstrap credentials
  stop working (AF-14).
- `POST /admins` creates an identity without roles or factors.
- Invitation and recovery: proposed by one security admin, approved by a
  second; neither may be the target (AF-09, AF-10). Approval returns the
  one-time credential (24 h); only its digest is stored. It is consumed only
  together with a verified factor, exactly once under concurrency (AF-02,
  AF-15), and never yields a session (AF-13).
- Recovery registration revokes all old factors, sessions and challenges in
  the same transaction (AF-12).
- Adding a factor needs fresh step-up (AF-06); removing the last one is
  refused (AF-07); removal revokes every session (AF-08).

## Not in this slice

Roles and role proposals (AA10, AA14), content workflow, audit and ticket
reads, aggregate health: S5-01b. Web client: S5-01c. Signed manifests: S5-02.

## Contract gaps

- C46 Admin identity creation (`POST /admins`) and current-session read
  (`GET /auth/session`) are not in admin OpenAPI 0.3.
- C47 `admin_challenge.admin_id` must be nullable (unknown e-mail, no
  enumeration) and needs `session_id` (step-up binding) and `created_at`.
- C48 `admin_session` needs a CSRF digest; `admin_identity` needs
  `suspended_at` and `created_by` (doc 48 suspension).
- C49 Bootstrap needs a `bootstrap` proposal purpose without proposer and a
  `bootstrap_state` record (AF-14).
- C50 `admin_factor.credential_id` is stored as the base64url text WebAuthn
  uses, plus `transports`.
- C51 `admin_audit` needs a `reason` code column for denied attempts.
