import {
  createHash,
  createPrivateKey,
  createPublicKey,
  KeyObject,
  sign,
  verify,
} from 'node:crypto';
import { z } from 'zod';

/**
 * Ed25519 content signing (ADR-14) and key management (doc 34 INF07,
 * ADR-30). A keyring lists every content key the service knows with its
 * status; exactly one is `active` and signs new releases.
 *
 * - `env` mode (development and CI): the private key comes from the
 *   environment and releases are signed in the publishing transaction.
 * - `detached` mode (required in production): the service never holds the
 *   private key. A change writes an unsigned pending release; the key holder
 *   signs its exact bytes offline (`npm run content-key -- sign`) and
 *   uploads the signature, which is checked against the active public key.
 */
export type KeyStatus = 'active' | 'next' | 'retired' | 'revoked';

export const KEY_ID = /^[a-z0-9-]{1,64}$/;
const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export interface ContentKey {
  spki: string;
  status: KeyStatus;
}

export interface ContentSigner {
  readonly keyId: string;
  sign(data: Buffer): string;
}

export class EnvSigner implements ContentSigner {
  private readonly key: KeyObject;

  constructor(
    readonly keyId: string,
    pkcs8Base64: string,
  ) {
    this.key = createPrivateKey({
      key: Buffer.from(pkcs8Base64, 'base64'),
      format: 'der',
      type: 'pkcs8',
    });
    if (this.key.asymmetricKeyType !== 'ed25519') {
      throw new Error('content signing key must be Ed25519');
    }
  }

  sign(data: Buffer): string {
    return sign(null, data, this.key).toString('base64url');
  }

  publicKeyBase64(): string {
    return createPublicKey(this.key)
      .export({ format: 'der', type: 'spki' })
      .toString('base64');
  }
}

/** True for a base64 Ed25519 SubjectPublicKeyInfo (44 bytes DER). */
export function isEd25519Spki(spki: string): boolean {
  const der = Buffer.from(spki, 'base64');
  return (
    der.length === 44 &&
    der.subarray(0, 12).equals(SPKI_PREFIX) &&
    der.toString('base64') === spki
  );
}

/** Short public fingerprint for ceremonies and key ids: sha256(SPKI DER). */
export function fingerprint(spki: string): string {
  return createHash('sha256').update(Buffer.from(spki, 'base64')).digest('hex');
}

const KeyringJson = z.record(
  z.string().regex(KEY_ID),
  z.strictObject({
    spki: z.string().refine(isEd25519Spki, 'expected Ed25519 SPKI, base64'),
    status: z.enum(['active', 'next', 'retired', 'revoked']),
  }),
);

export class ContentKeyring {
  readonly activeKeyId: string;
  readonly revokedKeyIds: string[];

  constructor(
    readonly keys: Record<string, ContentKey>,
    /** Present only in `env` mode. */
    readonly online: ContentSigner | null,
  ) {
    const active = Object.entries(keys).filter(
      ([, k]) => k.status === 'active',
    );
    if (active.length !== 1) {
      throw new Error('content keyring needs exactly one active key');
    }
    this.activeKeyId = active[0]![0];
    const spkis = Object.values(keys).map((k) => k.spki);
    if (new Set(spkis).size !== spkis.length) {
      throw new Error('content keyring lists the same public key twice');
    }
    this.revokedKeyIds = Object.entries(keys)
      .filter(([, k]) => k.status === 'revoked')
      .map(([id]) => id)
      .sort();
    if (online && online.keyId !== this.activeKeyId) {
      throw new Error('the online signing key must be the active key');
    }
  }

  /** Verifies a signature over [body] by the active key only. */
  verifyActive(keyId: string, body: string, signature: string): boolean {
    if (keyId !== this.activeKeyId) return false;
    return verifySignature(
      { [keyId]: this.keys[keyId]!.spki },
      keyId,
      body,
      signature,
    );
  }
}

/**
 * Builds the keyring from configuration. `CONTENT_KEYS` is JSON
 * `{"<key id>": {"spki": "<base64>", "status": "active|next|retired|revoked"}}`
 * and holds public keys only. In `env` mode it may be omitted; the env key is
 * then the only, active key.
 */
export function keyringFromConfig(c: {
  CONTENT_SIGNING_MODE: 'env' | 'detached';
  CONTENT_SIGNING_KEY?: string;
  CONTENT_SIGNING_KEY_ID?: string;
  CONTENT_KEYS?: string;
}): ContentKeyring {
  let keys: Record<string, ContentKey> | null = null;
  if (c.CONTENT_KEYS) {
    let raw: unknown;
    try {
      raw = JSON.parse(c.CONTENT_KEYS);
    } catch {
      throw new Error('CONTENT_KEYS must be JSON');
    }
    const parsed = KeyringJson.safeParse(raw);
    if (!parsed.success) throw new Error('CONTENT_KEYS is malformed');
    keys = parsed.data;
  }
  if (c.CONTENT_SIGNING_MODE === 'detached') {
    if (c.CONTENT_SIGNING_KEY) {
      throw new Error('detached signing must not have a private key');
    }
    if (!keys) throw new Error('detached signing needs CONTENT_KEYS');
    return new ContentKeyring(keys, null);
  }
  if (!c.CONTENT_SIGNING_KEY || !c.CONTENT_SIGNING_KEY_ID) {
    throw new Error(
      'env signing needs CONTENT_SIGNING_KEY and CONTENT_SIGNING_KEY_ID',
    );
  }
  const signer = new EnvSigner(c.CONTENT_SIGNING_KEY_ID, c.CONTENT_SIGNING_KEY);
  const spki = signer.publicKeyBase64();
  if (!keys) keys = { [signer.keyId]: { spki, status: 'active' } };
  if (keys[signer.keyId]?.spki !== spki) {
    throw new Error(
      'CONTENT_KEYS does not list the env key with its public key',
    );
  }
  return new ContentKeyring(keys, signer);
}

/** Verification as a client does it: pinned SPKI keys by key id. */
export function verifySignature(
  keys: Record<string, string>,
  keyId: string,
  body: string,
  signature: string,
): boolean {
  const spki = keys[keyId];
  if (!spki || !/^[A-Za-z0-9_-]{86}$/.test(signature)) return false;
  const key = createPublicKey({
    key: Buffer.from(spki, 'base64'),
    format: 'der',
    type: 'spki',
  });
  return verify(
    null,
    Buffer.from(body, 'utf8'),
    key,
    Buffer.from(signature, 'base64url'),
  );
}
