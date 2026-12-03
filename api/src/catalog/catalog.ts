import { canonicalJson } from '../common/canonical';
import type { Db } from '../db/database';
import type { CardBody } from '../content/schemas';
import type { ContentSigner } from './signer';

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
}

export interface SignedCatalog {
  body: string;
  signature: string;
  keyId: string;
}

/**
 * Writes the next signed release from the live publication state. Runs in the
 * publish/retire/revoke transaction under a global lock, so sequences are
 * gapless and every state change is signed before it commits. Revocations are
 * kept forever so a revoked hash can never come back (ADM04, ADM12).
 */
export async function writeRelease(
  c: Db,
  signer: ContentSigner,
  ttlMs: number,
): Promise<CatalogDocument> {
  await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 3))', [
    'catalog',
  ]);
  const seq = (
    await c.query<{ next: number }>(
      'SELECT COALESCE(max(sequence), 0) + 1 AS next FROM catalog_release',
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
    keyId: signer.keyId,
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
  };
  const body = canonicalJson(doc);
  const signature = signer.sign(Buffer.from(body, 'utf8'));
  await c.query(
    `INSERT INTO catalog_release(sequence, body, signature, key_id, issued_at, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [seq, body, signature, signer.keyId, now.now, now.until],
  );
  return doc;
}

export async function latestRelease(c: Db): Promise<SignedCatalog | null> {
  const r = (
    await c.query<{ body: string; signature: string; key_id: string }>(
      'SELECT body, signature, key_id FROM catalog_release ORDER BY sequence DESC LIMIT 1',
    )
  ).rows[0];
  return r ? { body: r.body, signature: r.signature, keyId: r.key_id } : null;
}
