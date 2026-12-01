import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export type DigestPurpose =
  'session' | 'csrf' | 'challenge' | 'enrollment' | 'idempotency' | 'rate';

/** Keyed digest; raw tokens and challenges are never stored (doc 48). */
export class Digester {
  private readonly key: Buffer;
  constructor(base64Key: string) {
    this.key = Buffer.from(base64Key, 'base64');
    if (this.key.length < 32) throw new Error('digest key too short');
  }

  digest(purpose: DigestPurpose, value: string | Buffer): Buffer {
    return createHmac('sha256', this.key)
      .update(purpose)
      .update('\0')
      .update(value)
      .digest();
  }

  equals(purpose: DigestPurpose, value: string, expected: Buffer): boolean {
    const d = this.digest(purpose, value);
    return d.length === expected.length && timingSafeEqual(d, expected);
  }
}

export const randomToken = (bytes = 32) =>
  randomBytes(bytes).toString('base64url');
