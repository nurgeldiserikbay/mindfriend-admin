import { z } from 'zod';

const id = z.string().regex(/^[A-Z0-9_-]{1,32}$/);

/** Plain text: no control characters other than line breaks, no markup. */
export const text = (max: number) =>
  z
    .string()
    .trim()
    .min(1)
    .max(max)
    .refine((v) => ![...v].some(forbidden), { message: 'plain_text' });

/** Control characters other than a line break, and markup brackets. */
function forbidden(ch: string): boolean {
  const c = ch.codePointAt(0)!;
  return (c < 0x20 && c !== 0x0a) || c === 0x7f || ch === '<' || ch === '>';
}

/** C56: same fields as the bundled app catalog (doc 22, doc 29 Card bodies). */
export const CardBody = z
  .strictObject({
    id,
    number: z.number().int().min(1).max(100),
    stage: z.enum(['selection', 'practice', 'consolidation', 'maintenance']),
    methodId: z.string().regex(/^M[0-9]{2}$/),
    title: text(200),
    instruction: text(2000),
    completionArtifact: text(200),
    durationMin: z.number().int().min(1).max(120),
    durationMax: z.number().int().min(1).max(120),
    sourceIds: z
      .array(z.string().regex(/^E[0-9]{2}$/))
      .max(20)
      .refine((a) => new Set(a).size === a.length, { message: 'duplicate' }),
  })
  .refine((c) => c.durationMax >= c.durationMin, {
    message: 'duration_range',
    path: ['durationMax'],
  });
export type CardBody = z.infer<typeof CardBody>;

export const DraftBody = z
  .strictObject({
    programId: id,
    locale: z.enum(['ru', 'kk', 'en']),
    title: z.string().trim().min(1).max(200),
    cards: z.array(CardBody).max(100),
  })
  .refine((d) => new Set(d.cards.map((c) => c.id)).size === d.cards.length, {
    message: 'duplicate_card_id',
    path: ['cards'],
  })
  .refine(
    (d) => new Set(d.cards.map((c) => c.number)).size === d.cards.length,
    { message: 'duplicate_card_number', path: ['cards'] },
  );

const exact = {
  revision: z.number().int().min(1),
  hash: z.string().regex(/^[0-9a-f]{64}$/),
};

export const Transition = z.strictObject({
  ...exact,
  reason: z.string().trim().min(1).max(2000),
});

export const Review = z.strictObject({
  ...exact,
  kind: z.enum(['clinical', 'license', 'locale']),
  decision: z.enum(['approve', 'reject']),
  reason: z.string().max(2000),
});

export const ListQuery = z.strictObject({
  status: z
    .enum([
      'draft',
      'submitted',
      'in_review',
      'approved',
      'rejected',
      'published',
      'retired',
      'revoked',
    ])
    .optional(),
  programId: id.optional(),
});
