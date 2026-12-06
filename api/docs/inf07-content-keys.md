# INF07 Content signing keys: custody, rotation, revocation

Docs: 34 (INF07), 33 (SEC07), ADR-14, ADR-30 (proposed in mindfriend-docs).
Code: `src/catalog/signer.ts` (keyring), `src/catalog/catalog.ts`
(pending releases, signature acceptance), `src/catalog/offline.ts` and
`src/catalog/content-key-cli.ts` (offline tool), migration 0005.

## Model

- Every content key has a public id and a status: `active` (signs new
  releases, exactly one), `next` (generated and pinned in the app ahead of a
  rotation), `retired` (no longer signs) or `revoked` (compromised or lost;
  listed in every release as `revokedKeyIds` so clients refuse it for good).
- The service is configured with public keys only:
  `CONTENT_KEYS={"<key id>": {"spki": "<base64>", "status": "active"}, ...}`.
- `CONTENT_SIGNING_MODE=detached` (required when `NODE_ENV=production`): the
  service never holds a private key. Publish, retire, revoke and reissue write
  an unsigned pending release (`catalog_release_pending`). The key holder
  signs its exact bytes offline and uploads the signature; the service checks
  it against the active public key and only then makes it the latest release.
- `CONTENT_SIGNING_MODE=env` (development and CI only): the private key comes
  from `CONTENT_SIGNING_KEY`/`CONTENT_SIGNING_KEY_ID` and releases are signed
  at once.

Where the production private key lives is an owner decision (asked
2026-12-06). The procedure below assumes an encrypted key file kept offline;
a hardware token or KMS can replace `content-key sign` without changing the
release format or the API.

## Ceremony: first key (and every `next` key)

On an offline machine with this repository built (`npm ci && npm run build`):

```sh
read -rs MF_KEY_PASSPHRASE; export MF_KEY_PASSPHRASE   # 16+ characters
npm run content-key -- generate /secure/dir            # optional --id <key-id>
```

This writes `<key-id>.pkcs8.pem` (encrypted, mode 0600) and
`<key-id>.public.json` (key id, SPKI, SHA-256 fingerprint) and prints them.

1. Copy the encrypted PEM to two offline backups kept apart; store the
   passphrase separately (password manager or sealed envelope).
2. Read the fingerprint aloud or compare it on a second screen when adding
   the public key anywhere.
3. Add the public key to `CONTENT_KEYS` on the admin service and to
   `CONTENT_PUBLIC_KEYS` on the cloud import (mindfriend-back), with the
   status it should have.
4. Pin it in the app: `pinnedContentKeys` in mindfriend-front
   (`lib/core/catalog/signed_release.dart`) and ship an app release.

Never put the PEM, the passphrase or a raw private key into git, CI
variables, the admin database, a chat or a ticket.

## Signing a release

1. In the admin web, section "Выпуски", copy the "Файл для подписи" text into
   `pending.json` (or `GET /admin/v1/catalog/releases/pending`).
2. Offline: `npm run content-key -- show pending.json`, check the packages,
   versions, revocations and revoked keys against what was approved.
3. `npm run content-key -- sign pending.json --key <id>.pkcs8.pem --id <id> --yes`
4. Paste the printed `{"signature": ...}` into "Подпись" and upload. The
   service refuses a signature that does not verify (`bad_signature`), a
   release that is no longer the newest pending one (`superseded`), one made
   for a key that is no longer active (`key_changed`) and one that expired
   before signing (`expired`). In those cases reissue and sign again.
5. Export as before: `npm run export-catalog -- release.json`, then
   `npm run content-key -- verify release.json --keys <id>.public.json`
   before importing it into the cloud service.

A release expires on clients after `CATALOG_TTL_MS` (30 days proposed);
reissue and sign before that (section "Перевыпуск", security admin with
step-up).

## Planned rotation

1. Generate the `next` key (ceremony above) and pin it in the app next to
   the active key. Wait until the app versions without it are no longer
   supported.
2. Change `CONTENT_KEYS`: old key `retired`, new key `active`. Restart the
   admin service, reissue the catalog and sign it with the new key.
3. Update `CONTENT_PUBLIC_KEYS` on the cloud import.
4. In a later app release drop the retired key from `pinnedContentKeys`.

## Compromise or loss of the active key

1. Mark the key `revoked` and the `next` key `active` in `CONTENT_KEYS`
   (this is why a `next` key should always be pinned). Restart, reissue,
   sign with the `next` key.
2. Every client that receives this release records the revoked key id and
   from then on refuses releases signed with it, even if they carry a higher
   sequence. The cloud import does the same.
3. Remove the revoked key from `pinnedContentKeys` in the next app release
   and generate a new `next` key.
4. Known limit: a client that has already accepted an attacker's release
   with a very high sequence will refuse legitimate releases until an app
   update resets its catalog state. See ADR-30.

If no `next` key was pinned, revocation reaches clients only through an app
update that removes the key from `pinnedContentKeys`.
