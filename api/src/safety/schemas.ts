import { z } from 'zod';
import { text } from '../content/schemas';

/** Doc 55 proposes six months between verification and expiry. */
export const MAX_VALIDITY_DAYS = 190;
const DAY = 86_400_000;

const https = z
  .string()
  .max(500)
  .refine((v) => {
    try {
      const u = new URL(v);
      return u.protocol === 'https:' && !u.username && !u.password;
    } catch {
      return false;
    }
  }, 'https_url');
const date = z.iso.date();

/**
 * One row of the doc 55 schema, in camelCase. `contact` is a dialable
 * number for emergency/helpline/text, an https URL for web, and null for
 * guidance. An approved row needs a verification date and an expiry at
 * most six months later.
 */
export const SafetyEntry = z
  .strictObject({
    country: z.string().regex(/^[A-Z]{2}$/),
    id: z.string().regex(/^[a-z0-9-]{1,64}$/),
    kind: z.enum(['emergency', 'helpline', 'text', 'web', 'guidance']),
    locale: z.enum(['ru', 'kk', 'en']),
    label: text(200),
    contact: z.string().trim().min(1).max(500).nullable(),
    hours: text(200).nullable(),
    sourceUrl: https,
    verifiedAt: date.nullable(),
    expiresAt: date.nullable(),
    reviewStatus: z.enum(['pending', 'approved', 'retired']),
  })
  .superRefine((e, ctx) => {
    const issue = (message: string, path: string) =>
      ctx.addIssue({ code: 'custom', message, path: [path] });
    if (e.kind === 'guidance') {
      if (e.contact !== null) issue('guidance_has_no_contact', 'contact');
    } else if (e.contact === null) {
      issue('contact_required', 'contact');
    } else if (e.kind === 'web') {
      if (!https.safeParse(e.contact).success) issue('https_url', 'contact');
    } else if (!/^\+?[0-9][0-9 ()-]{0,30}$/.test(e.contact)) {
      issue('phone_number', 'contact');
    }
    if (e.verifiedAt && e.expiresAt) {
      const span = Date.parse(e.expiresAt) - Date.parse(e.verifiedAt);
      if (span <= 0 || span > MAX_VALIDITY_DAYS * DAY) {
        issue('validity_window', 'expiresAt');
      }
    }
    if (e.reviewStatus === 'approved' && (!e.verifiedAt || !e.expiresAt)) {
      issue('approved_needs_verification', 'verifiedAt');
    }
  });
export type SafetyEntry = z.infer<typeof SafetyEntry>;

export const DirectoryBody = z.strictObject({
  /** The revision this edit starts from; null for the first one. */
  baseRevision: z.number().int().min(1).nullable(),
  entries: z
    .array(SafetyEntry)
    .max(500)
    .refine(
      (a) =>
        new Set(a.map((e) => `${e.country}|${e.id}|${e.locale}`)).size ===
        a.length,
      { message: 'duplicate_entry' },
    ),
});

const exact = {
  hash: z.string().regex(/^[0-9a-f]{64}$/),
};

export const DirectorySubmit = z.strictObject(exact);

export const DirectoryReview = z
  .strictObject({
    ...exact,
    kind: z.enum(['clinical', 'locale']),
    locale: z.enum(['ru', 'kk', 'en']).optional(),
    decision: z.enum(['approve', 'reject']),
    reason: z.string().trim().min(1).max(2000),
  })
  .refine((r) => (r.kind === 'locale') === (r.locale !== undefined), {
    message: 'locale_review_needs_locale',
  });

export const DirectoryPublish = z.strictObject({
  ...exact,
  reason: z.string().trim().min(1).max(2000),
});

/** Approved entries past their expiry date block a release (ADM11). */
export function expiredEntries(entries: SafetyEntry[], now: Date): string[] {
  const today = now.toISOString().slice(0, 10);
  return entries
    .filter(
      (e) =>
        e.reviewStatus === 'approved' &&
        e.expiresAt !== null &&
        e.expiresAt <= today,
    )
    .map((e) => `${e.country}/${e.id}/${e.locale}`);
}
