import { z } from 'zod';
import { email } from '../common/validation';

const b64url = z
  .string()
  .min(1)
  .max(4096)
  .regex(/^[A-Za-z0-9_-]+=*$/);

export const LoginChallenge = z.strictObject({ email });

export const Assertion = z.strictObject({
  challengeId: z.uuid(),
  id: b64url.max(1400),
  clientDataJSON: b64url,
  authenticatorData: b64url,
  signature: b64url,
  userHandle: b64url.max(128).nullable(),
});

export const RegisterChallenge = z.strictObject({
  credential: z.string().min(32).max(512).optional(),
});

export const RegisterVerify = z.strictObject({
  challengeId: z.uuid(),
  enrollmentCredential: z.string().max(512).optional(),
  credential: z.strictObject({
    id: b64url.max(1400),
    rawId: b64url.max(1400),
    type: z.literal('public-key'),
    response: z.looseObject({
      clientDataJSON: b64url,
      attestationObject: b64url.max(16384),
      transports: z.array(z.string().max(32)).max(8).optional(),
    }),
    clientExtensionResults: z.record(z.string(), z.unknown()).default({}),
    authenticatorAttachment: z.enum(['platform', 'cross-platform']).optional(),
  }),
});

export const Target = z.strictObject({ targetId: z.uuid() });
export const NewAdmin = z.strictObject({ email });
