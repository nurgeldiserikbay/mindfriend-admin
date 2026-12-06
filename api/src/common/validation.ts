import { z } from 'zod';
import { Errors } from './errors';

export function parse<T extends z.ZodType>(
  schema: T,
  value: unknown,
): z.infer<T> {
  const r = schema.safeParse(value);
  if (!r.success) {
    throw Errors.invalid(
      r.error.issues.map((i) => ({
        path: i.path.join('.'),
        code: i.code,
        // Our own rule codes only; never zod's text, which may echo input.
        ...(i.code === 'custom' ? { rule: i.message } : {}),
      })),
    );
  }
  return r.data;
}

export const uuid = z.uuid();

export function parseId(v: string): string {
  return parse(uuid, v);
}

/** Admin e-mail is an identifier only: trimmed and lowercased. */
export const email = z
  .string()
  .trim()
  .toLowerCase()
  .max(254)
  .regex(/^[^\s@]{1,64}@[a-z0-9.-]+\.[a-z0-9-]{2,}$/);
