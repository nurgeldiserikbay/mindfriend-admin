import { z } from 'zod';

const id = z.string().regex(/^[A-Z0-9_-]{1,32}$/);

export const DraftBody = z.strictObject({
  programId: id,
  locale: z.enum(['ru', 'kk', 'en']),
  title: z.string().trim().min(1).max(200),
  cardIds: z.array(id).max(100),
});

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
