# S5-02a Signed catalog releases

Docs: ADR-14, 17, 24, 29, 33 (SEC07), 34 (INF07). Migration
`0003_signed_catalog.sql`.

## Release

Every publish, retire and revoke writes the next catalog release in the
same transaction, under a global lock:

```json
{ "format": "mindfriend.catalog/1", "sequence": 7, "issuedAt": "...",
  "expiresAt": "...", "keyId": "...",
  "packages": [{ "programId", "locale", "version", "draftId", "contentHash",
                 "manifestHash", "title", "cardIds", "publishedAt",
                 "approvalExpiresAt" }],
  "revocations": [{ "programId", "locale", "version", "contentHash", "revokedAt" }] }
```

- `body` is canonical JSON (sorted keys) and is signed byte-exact with
  Ed25519; clients verify against pinned SPKI keys by `keyId` before parsing
  anything else (SEC07).
- `sequence` is gapless and strictly increasing; clients refuse a release
  whose sequence is not above the last accepted one (rollback protection).
- `packages` lists live publications only; retired content drops out but is
  not revoked (pinned enrollments continue, doc 24).
- `revocations` is never trimmed: a revoked hash can never come back
  (ADM04, ADM12). Clients act on discovery and stop affected future tasks
  (ENG-14, UX18).
- `approvalExpiresAt` is the earliest approval expiry; `expiresAt` (30 days,
  proposed) bounds how long a client trusts a release without a newer one.
- Releases are append-only.

## Access

`GET /admin/v1/catalog/releases/latest` (publisher, security admin,
auditor) returns `{body, signature, keyId}` for the release preview, and
`npm run export-catalog -- <file>` writes the same JSON for the distribution
pipeline. Clients never call the admin origin; the user API serves the
release (S5-02b).

## Key custody

Development and CI read an Ed25519 PKCS#8 key from `CONTENT_SIGNING_KEY`
and `CONTENT_SIGNING_KEY_ID`. Production refuses to start with an
environment key: KMS/HSM custody and the rotation ceremony (INF07) are owner
decisions. Rotation is supported by `keyId`; clients pin a set of keys.

## Not in this slice

ADM11 (expired safety resources block a release) needs the safety resource
directory (A10), which has no admin schema yet (gap C56). Card bodies are not
part of the admin contract; the catalog pins the content hash of the draft
(program, locale, title, card ids).

## Contract gaps

- C59 Catalog release format, sequence and key id are not in the contracts;
  `content_package` (SQLite) has `signature` but no sequence or key id.
