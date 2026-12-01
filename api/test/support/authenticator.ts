import {
  createHash,
  generateKeyPairSync,
  KeyObject,
  randomBytes,
  sign,
} from 'node:crypto';

/** Minimal CBOR encoder for test attestations (ints, bytes, text, maps). */
function head(major: number, n: number): Buffer {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  if (n < 65536) {
    const b = Buffer.alloc(3);
    b[0] = (major << 5) | 25;
    b.writeUInt16BE(n, 1);
    return b;
  }
  const b = Buffer.alloc(5);
  b[0] = (major << 5) | 26;
  b.writeUInt32BE(n, 1);
  return b;
}

type Cbor = number | string | Buffer | Map<Cbor, Cbor>;

function cbor(v: Cbor): Buffer {
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === 'string') {
    const b = Buffer.from(v, 'utf8');
    return Buffer.concat([head(3, b.length), b]);
  }
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  const parts = [head(5, v.size)];
  for (const [k, x] of v) parts.push(cbor(k), cbor(x));
  return Buffer.concat(parts);
}

const sha256 = (b: Buffer | string) => createHash('sha256').update(b).digest();
const b64 = (b: Buffer) => b.toString('base64url');

export interface Options {
  origin: string;
  rpId: string;
}

/**
 * Software WebAuthn authenticator (ES256, "none" attestation) so the server
 * runs the real library checks. Flags can be dropped to exercise AA03/AF-04.
 */
export class SoftAuthenticator {
  readonly credentialId = randomBytes(16);
  private readonly privateKey: KeyObject;
  private readonly publicKey: KeyObject;
  counter = 0;

  constructor(private readonly o: Options) {
    const kp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    this.privateKey = kp.privateKey;
    this.publicKey = kp.publicKey;
  }

  get id(): string {
    return b64(this.credentialId);
  }

  private cose(): Buffer {
    const jwk = this.publicKey.export({ format: 'jwk' });
    return cbor(
      new Map<Cbor, Cbor>([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, Buffer.from(jwk.x!, 'base64url')],
        [-3, Buffer.from(jwk.y!, 'base64url')],
      ]),
    );
  }

  private clientData(type: string, challenge: string, origin: string) {
    return Buffer.from(
      JSON.stringify({ type, challenge, origin, crossOrigin: false }),
    );
  }

  register(
    challenge: string,
    opt: { uv?: boolean; origin?: string; rpId?: string } = {},
  ) {
    const flags = 0x01 | (opt.uv === false ? 0 : 0x04) | 0x40;
    const len = Buffer.alloc(2);
    len.writeUInt16BE(this.credentialId.length);
    const count = Buffer.alloc(4);
    count.writeUInt32BE(this.counter);
    const authData = Buffer.concat([
      sha256(opt.rpId ?? this.o.rpId),
      Buffer.from([flags]),
      count,
      Buffer.alloc(16),
      len,
      this.credentialId,
      this.cose(),
    ]);
    const att = cbor(
      new Map<Cbor, Cbor>([
        ['fmt', 'none'],
        ['attStmt', new Map()],
        ['authData', authData],
      ]),
    );
    return {
      id: this.id,
      rawId: this.id,
      type: 'public-key' as const,
      response: {
        clientDataJSON: b64(
          this.clientData(
            'webauthn.create',
            challenge,
            opt.origin ?? this.o.origin,
          ),
        ),
        attestationObject: b64(att),
        transports: ['usb'],
      },
      clientExtensionResults: {},
    };
  }

  assert(
    challengeId: string,
    challenge: string,
    opt: { uv?: boolean; origin?: string; counter?: number } = {},
  ) {
    this.counter = opt.counter ?? this.counter + 1;
    const count = Buffer.alloc(4);
    count.writeUInt32BE(this.counter);
    const authData = Buffer.concat([
      sha256(this.o.rpId),
      Buffer.from([0x01 | (opt.uv === false ? 0 : 0x04)]),
      count,
    ]);
    const cd = this.clientData(
      'webauthn.get',
      challenge,
      opt.origin ?? this.o.origin,
    );
    const signature = sign(
      'sha256',
      Buffer.concat([authData, sha256(cd)]),
      this.privateKey,
    );
    return {
      challengeId,
      id: this.id,
      clientDataJSON: b64(cd),
      authenticatorData: b64(authData),
      signature: b64(signature),
      userHandle: null,
    };
  }
}
