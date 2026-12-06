import { canonicalJson } from '../common/canonical';
import type { Db } from '../db/database';
import type { CardBody } from '../content/schemas';
import type { ContentKeyring } from './signer';

export const CATALOG_FORMAT = 'mindfriend.catalog/1';

export interface CatalogPackage {
  programId: string;
  locale: string;
  version: number;
  draftId: string;
  contentHash: string;
  manifestHash: string;
  title: string;
  cardIds: string[];
  /** C56: card text under the release signature; absent for drafts made before card bodies. */
  cards?: CardBody[];
  publishedAt: string;
  approvalExpiresAt: string;
}

export interface CatalogRevocation {
  programId: string;
  locale: string;
  version: number;
  contentHash: string;
  revokedAt: string;
}

export interface CatalogDocument {
  format: typeof CATALOG_FORMAT;
  sequence: number;
  issuedAt: string;
  expiresAt: string;
  keyId: string;
  packages: CatalogPackage[];
  revocations: CatalogRevocation[];
  /** INF07: content keys revoked for good; absent when none. */
  revokedKeyIds?: string[];
}

export interface SignedCatalog {
  body: string;
  signature: string;
  keyId: string;
}

export interface PendingRelease {
  sequence: number;
  body: string;
  keyId: string;
  issuedAt: string;
  expiresAt: string;
}

/**
 * Writes the next release from the live publication state. Runs in the
 * publish/retire/revoke transaction under a global lock, so sequences are
 * gapless and every state change is signed before it commits. Revocations are
 * kept forever so a revoked hash can never come back (ADM04, ADM12).
 * With an online key (`env` mode) it is signed at once; in `detached` mode it
 * waits in catalog_release_pending for the offline signature (ADR-30).
 */
export async function writeRelease(
  c: Db,
  keyring: ContentKeyring,
  ttlMs: number,
): Promise<CatalogDocument> {
  await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 3))', [
    'catalog',
  ]);
  const seq = (
    await c.query<{ next: number }>(
      `SELECT GREATEST(
                (SELECT COALESCE(max(sequence), 0) FROM catalog_release),
                (SELECT COALESCE(max(sequence), 0) FROM catalog_release_pending)) + 1 AS next`,
    )
  ).rows[0]!.next;
  const now = (
    await c.query<{ now: Date; until: Date }>(
      "SELECT now(), now() + $1 * interval '1 millisecond' AS until",
      [ttlMs],
    )
  ).rows[0]!;
  const packages = (
    await c.query<{
      program_id: string;
      locale: string;
      revision: number;
      draft_id: string;
      content_hash: string;
      manifest_hash: string;
      title: string;
      card_ids: string[];
      cards: CardBody[];
      published_at: Date;
      approval_expires_at: Date;
    }>(
      `SELECT p.program_id, p.locale, p.revision, p.draft_id, p.content_hash, p.manifest_hash,
              d.title, d.card_ids, d.cards, p.published_at,
              (SELECT min(r.expires_at) FROM draft_review r
                WHERE r.draft_id = p.draft_id AND r.revision = p.revision
                  AND r.content_hash = p.content_hash AND r.decision = 'approve') AS approval_expires_at
         FROM publication p JOIN content_draft d ON d.id = p.draft_id
        WHERE p.retired_at IS NULL AND p.revoked_at IS NULL
        ORDER BY p.program_id, p.locale`,
    )
  ).rows;
  const revocations = (
    await c.query<{
      program_id: string;
      locale: string;
      revision: number;
      content_hash: string;
      revoked_at: Date;
    }>(
      `SELECT program_id, locale, revision, content_hash, revoked_at FROM publication
        WHERE revoked_at IS NOT NULL ORDER BY revoked_at, program_id, locale`,
    )
  ).rows;
  const doc: CatalogDocument = {
    format: CATALOG_FORMAT,
    sequence: seq,
    issuedAt: now.now.toISOString(),
    expiresAt: now.until.toISOString(),
    keyId: keyring.activeKeyId,
    packages: packages.map((p) => ({
      programId: p.program_id,
      locale: p.locale,
      version: p.revision,
      draftId: p.draft_id,
      contentHash: p.content_hash,
      manifestHash: p.manifest_hash,
      title: p.title,
      cardIds: p.card_ids,
      ...(p.cards.length > 0 ? { cards: p.cards } : {}),
      publishedAt: p.published_at.toISOString(),
      approvalExpiresAt: p.approval_expires_at.toISOString(),
    })),
    revocations: revocations.map((r) => ({
      programId: r.program_id,
      locale: r.locale,
      version: r.revision,
      contentHash: r.content_hash,
      revokedAt: r.revoked_at.toISOString(),
    })),
    ...(keyring.revokedKeyIds.length > 0
      ? { revokedKeyIds: keyring.revokedKeyIds }
      : {}),
  };
  const body = canonicalJson(doc);
  if (!keyring.online) {
    await c.query(
      `INSERT INTO catalog_release_pending(sequence, body, key_id, issued_at, expires_at)
       VALUES ($1, $2, $3, $4, $5)`,
      [seq, body, doc.keyId, now.now, now.until],
    );
    return doc;
  }
  const signature = keyring.online.sign(Buffer.from(body, 'utf8'));
  await c.query(
    `INSERT INTO catalog_release(sequence, body, signature, key_id, issued_at, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [seq, body, signature, doc.keyId, now.now, now.until],
  );
  return doc;
}

/** The newest pending body when it is newer than every signed release. */
export async function pendingRelease(c: Db): Promise<PendingRelease | null> {
  const r = (
    await c.query<{
      sequence: string;
      body: string;
      key_id: string;
      issued_at: Date;
      expires_at: Date;
    }>(
      `SELECT p.sequence, p.body, p.key_id, p.issued_at, p.expires_at
         FROM catalog_release_pending p
        WHERE p.sequence > (SELECT COALESCE(max(sequence), 0) FROM catalog_release)
        ORDER BY p.sequence DESC LIMIT 1`,
    )
  ).rows[0];
  return r
    ? {
        sequence: Number(r.sequence),
        body: r.body,
        keyId: r.key_id,
        issuedAt: r.issued_at.toISOString(),
        expiresAt: r.expires_at.toISOString(),
      }
    : null;
}

export class SignatureRefused extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

/**
 * Accepts the offline signature for pending [sequence]: only the newest
 * pending body, only by the key that is active now, only before it expires,
 * and only if it verifies over the exact stored bytes. A repeat of the same
 * accepted signature is a no-op.
 */
export async function acceptSignature(
  c: Db,
  keyring: ContentKeyring,
  sequence: number,
  signature: string,
): Promise<{ sequence: number; keyId: string; repeated: boolean }> {
  await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 3))', [
    'catalog',
  ]);
  const signed = (
    await c.query<{ signature: string; key_id: string }>(
      'SELECT signature, key_id FROM catalog_release WHERE sequence = $1',
      [sequence],
    )
  ).rows[0];
  if (signed) {
    if (signed.signature === signature) {
      return { sequence, keyId: signed.key_id, repeated: true };
    }
    throw new SignatureRefused('already_signed');
  }
  const p = await pendingRelease(c);
  const row = (
    await c.query<{ sequence: string }>(
      'SELECT sequence FROM catalog_release_pending WHERE sequence = $1',
      [sequence],
    )
  ).rows[0];
  if (!row) throw new SignatureRefused('not_found');
  if (!p || p.sequence !== sequence) throw new SignatureRefused('superseded');
  if (p.keyId !== keyring.activeKeyId)
    throw new SignatureRefused('key_changed');
  const live = (
    await c.query<{ live: boolean }>('SELECT $1::timestamptz > now() AS live', [
      p.expiresAt,
    ])
  ).rows[0]!.live;
  if (!live) throw new SignatureRefused('expired');
  if (!keyring.verifyActive(p.keyId, p.body, signature)) {
    throw new SignatureRefused('bad_signature');
  }
  await c.query(
    `INSERT INTO catalog_release(sequence, body, signature, key_id, issued_at, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [sequence, p.body, signature, p.keyId, p.issuedAt, p.expiresAt],
  );
  return { sequence, keyId: p.keyId, repeated: false };
}

export async function latestRelease(c: Db): Promise<SignedCatalog | null> {
  const r = (
    await c.query<{ body: string; signature: string; key_id: string }>(
      'SELECT body, signature, key_id FROM catalog_release ORDER BY sequence DESC LIMIT 1',
    )
  ).rows[0];
  return r ? { body: r.body, signature: r.signature, keyId: r.key_id } : null;
}
