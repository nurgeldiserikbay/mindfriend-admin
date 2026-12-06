import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
} from 'node:crypto';
import { canonicalJson } from '../common/canonical';
import { CATALOG_FORMAT, type CatalogDocument } from './catalog';
import { fingerprint, KEY_ID, verifySignature } from './signer';

/**
 * Offline key ceremony and signing (INF07, ADR-30). Runs on the key holder's
 * machine, never on a server. The private key is stored only as encrypted
 * PKCS#8 PEM (PBES2, AES-256-CBC); the passphrase never touches disk.
 */
export const MIN_PASSPHRASE = 16;

export interface GeneratedKey {
  keyId: string;
  spki: string;
  fingerprint: string;
  encryptedPem: string;
}

export function defaultKeyId(spki: string, now = new Date()): string {
  const ym = now.toISOString().slice(0, 7);
  return `content-${ym}-${fingerprint(spki).slice(0, 8)}`;
}

export function generateContentKey(
  passphrase: string,
  keyId?: string,
): GeneratedKey {
  if (passphrase.length < MIN_PASSPHRASE) {
    throw new Error(`passphrase must be at least ${MIN_PASSPHRASE} characters`);
  }
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey
    .export({ format: 'der', type: 'spki' })
    .toString('base64');
  const id = keyId ?? defaultKeyId(spki);
  if (!KEY_ID.test(id)) throw new Error('key id must match ^[a-z0-9-]{1,64}$');
  const encryptedPem = privateKey
    .export({
      format: 'pem',
      type: 'pkcs8',
      cipher: 'aes-256-cbc',
      passphrase,
    })
    .toString();
  return { keyId: id, spki, fingerprint: fingerprint(spki), encryptedPem };
}

export interface PendingInput {
  sequence: number;
  body: string;
  keyId: string;
}

/** Reads `GET /catalog/releases/pending` output, with or without `{data}`. */
export function readPending(json: unknown): PendingInput {
  const o =
    json && typeof json === 'object' && 'data' in json
      ? (json as { data: unknown }).data
      : json;
  if (
    !o ||
    typeof o !== 'object' ||
    typeof (o as PendingInput).sequence !== 'number' ||
    typeof (o as PendingInput).body !== 'string' ||
    typeof (o as PendingInput).keyId !== 'string'
  ) {
    throw new Error('expected {sequence, body, keyId}');
  }
  return o as PendingInput;
}

/** What the key holder confirms before signing. */
export function summarize(p: PendingInput): {
  doc: CatalogDocument;
  lines: string[];
} {
  let doc: CatalogDocument;
  try {
    doc = JSON.parse(p.body) as CatalogDocument;
  } catch {
    throw new Error('release body is not JSON');
  }
  if (canonicalJson(doc) !== p.body)
    throw new Error('release body is not canonical');
  if (doc.format !== CATALOG_FORMAT) throw new Error('unknown release format');
  if (doc.sequence !== p.sequence) throw new Error('sequence mismatch');
  if (doc.keyId !== p.keyId) throw new Error('key id mismatch');
  const lines = [
    `release #${doc.sequence}, key ${doc.keyId}`,
    `issued ${doc.issuedAt}, expires ${doc.expiresAt}`,
    `${doc.packages.length} package(s):`,
    ...doc.packages.map(
      (k) =>
        `  ${k.programId} ${k.locale} v${k.version} ${k.contentHash.slice(0, 12)} (${k.cardIds.length} cards)`,
    ),
    `${doc.revocations.length} revoked package(s)`,
    `revoked keys: ${(doc.revokedKeyIds ?? []).join(', ') || 'none'}`,
  ];
  return { doc, lines };
}

/** Signs the exact pending bytes and checks the result before returning it. */
export function signPending(
  p: PendingInput,
  encryptedPem: string,
  passphrase: string,
  keyId: string,
): { sequence: number; signature: string } {
  summarize(p);
  if (p.keyId !== keyId) {
    throw new Error(`release expects key ${p.keyId}, not ${keyId}`);
  }
  const key = createPrivateKey({ key: encryptedPem, passphrase });
  if (key.asymmetricKeyType !== 'ed25519')
    throw new Error('not an Ed25519 key');
  const signature = sign(null, Buffer.from(p.body, 'utf8'), key).toString(
    'base64url',
  );
  const spki = createPublicKey(key)
    .export({ format: 'der', type: 'spki' })
    .toString('base64');
  if (!verifySignature({ [keyId]: spki }, keyId, p.body, signature)) {
    throw new Error('self-check failed');
  }
  return { sequence: p.sequence, signature };
}
