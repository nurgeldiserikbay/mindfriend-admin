import {
  createPrivateKey,
  createPublicKey,
  KeyObject,
  sign,
  verify,
} from 'node:crypto';

/**
 * Ed25519 content signing (ADR-14). Development and CI load the private key
 * from the environment; production refuses that, because key custody (KMS or
 * HSM, rotation) is an owner decision (doc 34 INF07).
 */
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

/** Verification as a client does it: pinned SPKI keys by key id. */
export function verifySignature(
  keys: Record<string, string>,
  keyId: string,
  body: string,
  signature: string,
): boolean {
  const spki = keys[keyId];
  if (!spki) return false;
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
