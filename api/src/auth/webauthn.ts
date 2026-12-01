import {
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { randomBytes } from 'node:crypto';
import { Config } from '../config';

export interface StoredFactor {
  credentialId: string;
  publicKey: Buffer;
  signCount: number;
  transports: string[];
}

/**
 * Maintained library for every WebAuthn check (doc 48): RP ID, origin,
 * challenge, signature, user verification. Only "none" attestation is
 * requested; no device attestation is relied on.
 */
export class WebAuthn {
  constructor(private readonly config: Config) {}

  newChallenge(): string {
    return randomBytes(32).toString('base64url');
  }

  async registrationOptions(a: {
    adminId: string;
    email: string;
    challenge: string;
    exclude: string[];
  }): Promise<PublicKeyCredentialCreationOptionsJSON> {
    return generateRegistrationOptions({
      rpName: 'MindFriend Admin',
      rpID: this.config.ADMIN_RP_ID,
      userName: a.email,
      userID: Buffer.from(a.adminId.replace(/-/g, ''), 'hex'),
      challenge: Buffer.from(a.challenge, 'base64url'),
      timeout: this.config.ADMIN_CHALLENGE_MS,
      attestationType: 'none',
      excludeCredentials: a.exclude.map((id) => ({ id })),
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'required',
      },
      supportedAlgorithmIDs: [-7, -8, -257],
    });
  }

  async verifyRegistration(
    response: RegistrationResponseJSON,
    matches: (challenge: string) => boolean,
  ) {
    try {
      const r = await verifyRegistrationResponse({
        response,
        expectedChallenge: matches,
        expectedOrigin: this.config.ADMIN_ORIGIN,
        expectedRPID: this.config.ADMIN_RP_ID,
        requireUserVerification: true,
        supportedAlgorithmIDs: [-7, -8, -257],
      });
      if (!r.verified || !r.registrationInfo.userVerified) return null;
      const c = r.registrationInfo.credential;
      return {
        credentialId: c.id,
        publicKey: Buffer.from(c.publicKey),
        signCount: c.counter,
        transports: (c.transports ?? []) as string[],
      } satisfies StoredFactor;
    } catch {
      return null;
    }
  }

  async verifyAuthentication(
    response: AuthenticationResponseJSON,
    factor: StoredFactor,
    matches: (challenge: string) => boolean,
  ): Promise<{ newCounter: number } | null> {
    try {
      const r = await verifyAuthenticationResponse({
        response,
        expectedChallenge: matches,
        expectedOrigin: this.config.ADMIN_ORIGIN,
        expectedRPID: this.config.ADMIN_RP_ID,
        requireUserVerification: true,
        credential: {
          id: factor.credentialId,
          publicKey: new Uint8Array(factor.publicKey),
          counter: factor.signCount,
        },
      });
      if (!r.verified || !r.authenticationInfo.userVerified) return null;
      return { newCounter: r.authenticationInfo.newCounter };
    } catch {
      return null;
    }
  }
}
