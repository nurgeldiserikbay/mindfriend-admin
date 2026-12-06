import { z } from 'zod';

const key = z
  .string()
  .regex(/^[A-Za-z0-9+/=_-]{43,}$/, 'expected >= 32 random bytes, base64');
const ms = z.coerce.number().int().positive();

const schema = z.object({
  NODE_ENV: z
    .enum(['development', 'test', 'production'])
    .default('development'),
  PORT: z.coerce.number().int().positive().default(3100),
  DATABASE_URL_ADMIN: z.string().min(1),
  /** HMAC key for session, CSRF, challenge and enrollment digests. */
  ADMIN_DIGEST_KEY: key,
  /** WebAuthn relying party and the only accepted browser origin (AA01). */
  ADMIN_RP_ID: z.string().min(1),
  ADMIN_ORIGIN: z.url(),
  /** Proposed durations from docs 37 and 48; need security review. */
  ADMIN_IDLE_MS: ms.default(15 * 60_000),
  ADMIN_ABSOLUTE_MS: ms.default(8 * 3600_000),
  ADMIN_STEP_UP_MS: ms.default(5 * 60_000),
  ADMIN_CHALLENGE_MS: ms.default(5 * 60_000),
  ADMIN_ENROLLMENT_MS: ms.default(24 * 3600_000),
  ADMIN_ROLE_PROPOSAL_MS: ms.default(24 * 3600_000),
  /** Review approvals expire (doc 29); 180 days is a proposal. */
  ADMIN_REVIEW_TTL_MS: ms.default(180 * 24 * 3600_000),
  ADMIN_IP_CHALLENGES_PER_10MIN: z.coerce.number().int().positive().default(30),
  ADMIN_IP_VERIFIES_PER_10MIN: z.coerce.number().int().positive().default(60),
  DB_PROBE_TIMEOUT_MS: ms.default(1000),
  /**
   * INF07/ADR-30: `env` signs with a private key from the environment
   * (development and CI only); `detached` holds public keys only and waits
   * for an offline signature (required in production).
   */
  CONTENT_SIGNING_MODE: z.enum(['env', 'detached']).default('env'),
  /** Ed25519 PKCS#8 DER, base64; `env` mode only, never in production. */
  CONTENT_SIGNING_KEY: z.string().min(1).optional(),
  CONTENT_SIGNING_KEY_ID: z
    .string()
    .regex(/^[a-z0-9-]{1,64}$/)
    .optional(),
  /** Public keyring JSON, see `keyringFromConfig` (signer.ts). */
  CONTENT_KEYS: z.string().min(2).optional(),
  /** A catalog not refreshed within this window is stale on clients (proposed). */
  CATALOG_TTL_MS: ms.default(30 * 24 * 3600_000),
});

export type Config = z.infer<typeof schema>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const config = schema.parse(env);
  const origin = new URL(config.ADMIN_ORIGIN);
  if (config.NODE_ENV === 'production' && origin.protocol !== 'https:') {
    throw new Error('ADMIN_ORIGIN must be https in production');
  }
  if (
    origin.hostname !== config.ADMIN_RP_ID &&
    !origin.hostname.endsWith(`.${config.ADMIN_RP_ID}`)
  ) {
    throw new Error('ADMIN_RP_ID must be the origin host or a parent domain');
  }
  if (
    config.NODE_ENV === 'production' &&
    (config.CONTENT_SIGNING_MODE !== 'detached' || config.CONTENT_SIGNING_KEY)
  ) {
    throw new Error(
      'production signs content offline: set CONTENT_SIGNING_MODE=detached and no private key (ADR-30)',
    );
  }
  if (config.ADMIN_IDLE_MS > config.ADMIN_ABSOLUTE_MS) {
    throw new Error('idle timeout exceeds absolute timeout');
  }
  return config;
}
