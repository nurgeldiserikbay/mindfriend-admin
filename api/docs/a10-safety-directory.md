# A10 Safety resource directory

Docs: 29 (A10, ADM11), 31 (Edit safety directory: E, independent review
before publish), 55 (row schema, verification, six-month expiry). Migration
0006. Closes the rest of gap C56.

## Workflow

1. Editor saves the whole directory (`PUT /safety/directory`, `baseRevision`
   = latest revision or null). Every save is a new immutable revision; older
   open revisions become `superseded`.
2. Editor submits (`POST /safety/directory/:revision/submit`, exact hash).
3. Reviewers approve or reject the exact hash
   (`POST /safety/directory/:revision/reviews`): one `clinical` review and
   one `locale` review for every language present. Not the author; needs the
   matching reviewer qualification. Reviews expire with
   `ADMIN_REVIEW_TTL_MS`.
4. A publisher who is neither the author nor a reviewer publishes with
   step-up (`POST /safety/directory/:revision/publish`). This writes the
   next catalog release, which carries the live directory as
   `safetyDirectory {revision, contentHash, publishedAt, entries}` under the
   release signature (online, or pending the offline signature, INF07).

## Rules

- Row schema from doc 55 in camelCase: `country` (ISO alpha-2), `id`,
  `kind` (emergency, helpline, text, web, guidance), `locale`, `label`,
  `contact` (dialable number; https URL for web; null for guidance),
  `hours`, `sourceUrl` (https), `verifiedAt`, `expiresAt` (dates),
  `reviewStatus` (pending, approved, retired). Plain text only.
- An `approved` row needs `verifiedAt` and `expiresAt`, at most 190 days
  apart. Nothing is approved by default; crisis contacts stay `pending`
  until a responsible person verifies them at the primary source and the
  clinical reviewer approves (doc 55). The service never suggests numbers.
- ADM11: while the live directory has an approved row past `expiresAt`,
  content publication and catalog reissue are refused (`resource_expired`),
  and so is publishing a directory revision with such rows. Retire and
  revoke are never blocked.

## Not done

- The app still shows the bundled package (assets/safety); installing the
  directory from a signed release waits for pinned production keys, like
  card texts.
- The web editor edits the rows as JSON with a table preview; a field form
  is a follow-up.
