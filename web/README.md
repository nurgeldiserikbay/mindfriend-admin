# MindFriend admin web (S5-01c)

React + Vite client for the admin API (`/admin/v1`). Russian UI, styled after
`mockups/admin` in mindfriend-docs. Docs 29, 31, 34, 37, 48.

```sh
npm ci
npm run dev        # proxies /admin/v1 to http://localhost:3100
npm test           # vitest + jsdom, fake API and fake authenticator
npm run build      # static files in dist/
```

## Security model

- Served from the admin origin together with the API (same origin, no CORS).
  `index.html` carries a strict CSP (`'self'` only, no inline script or style)
  and `no-referrer`; production should send the same policy as a header.
- Session: the API's `__Host-admin_session` HttpOnly cookie. The CSRF token is
  held in memory only, never in `localStorage`, `sessionStorage` or a cookie
  the page can read (tested). A reload therefore means signing in again.
- Sign-in (A01): e-mail, then a WebAuthn assertion with user verification.
  No password, no SMS, no e-mail codes.
- Every write sends `X-CSRF-Token` and an `Idempotency-Key`. A key is created
  per user intent and reused when that intent is retried (including the retry
  after step-up); changing the input starts a new intent.
- Step-up: when the API answers `403 step_up_required` (publish, revoke,
  retire, role and factor changes, invitations), the UI asks for the key and
  repeats the same request with the same idempotency key.
- Edits send `If-Match` with the content hash; reviews and transitions carry
  revision and hash, so a stale screen is refused (`stale_revision`).
- Errors are shown as fixed Russian texts per error code; server messages
  are never rendered.
- Navigation hides sections the roles do not allow, and a hidden section is
  not loaded even by URL. This is convenience only: every rule is enforced by
  the API (PERM01 matrix in `api/test/permissions.test.ts`).

## Screens

| Screen | Roles | API |
|---|---|---|
| Sign-in, key enrollment with a one-time code | — | `auth/challenge`, `auth/verify`, `auth/factors/register/*` |
| Overview: session, aggregate health (A02, A14) | all | `auth/session`, `health` |
| Content list, editor, review, publish, retire, revoke (A03, A04, A07–A09) | editor, reviewer, publisher, auditor (read), security admin (retire/revoke) | `drafts…` |
| Administrators: create, role proposals and approval, invitation and recovery codes, reviewer qualifications, suspend (A11) | security admin | `admins…`, `role-proposals…`, `auth/invitations…`, `auth/recovery…` |
| Audit, sanitized, paged by time (A12) | auditor, security admin | `audit` |
| Assigned support tickets and replies (A13) | support | `tickets…` |
| Own keys: add a backup key, remove (never the last) | all | `auth/factors…` |

Revocation and suspension need an explicit confirmation checkbox. A one-time
enrollment code is shown once and can be hidden; it is never stored.

## Not in this slice

- Safety resource directory (ADM11): no schema yet (contract gap C56).
- Program and card authoring beyond ids: the content model for cards is
  authored in mindfriend-docs until the content pipeline is decided.

## Contract gaps

- C62 No endpoint lists pending role, invitation or recovery proposals, so
  the proposer passes the proposal id to the second admin out of band. A
  `GET` list for security admins would remove that step.
- C63 No endpoint returns the CSRF token of an existing session, so a page
  reload requires a new sign-in. This is the intended behaviour under doc 37
  (no tokens in browser storage); recorded so it is not "fixed" by storing
  the token.
