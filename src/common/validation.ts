import { z } from 'zod';
import { Errors } from './errors';

export function parse<T extends z.ZodType>(
  schema: T,
  value: unknown,
): z.infer<T> {
  const r = schema.safeParse(value);
  if (!r.success) {
    // Paths only; never the submitted values.
    throw Errors.invalid(
      r.error.issues.map((i) => ({ path: i.path.join('.'), code: i.code })),
    );
  }
  return r.data;
}

export const uuid = z.uuid();

export function idempotencyKey(header: string | string[] | undefined): string {
  const v = Array.isArray(header) ? header[0] : header;
  if (!v || v.length < 1 || v.length > 128)
    throw Errors.missingIdempotencyKey();
  return v;
}

/** Doc 27: trim, lowercase the domain, keep the local part as typed. */
export function normalizeEmail(raw: string): string | null {
  const v = raw.trim();
  const at = v.lastIndexOf('@');
  if (at < 1 || at === v.length - 1 || v.length > 254) return null;
  const local = v.slice(0, at);
  const domain = v.slice(at + 1).toLowerCase();
  if (
    /\s/.test(v) ||
    local.length > 64 ||
    !/^[a-z0-9.-]+\.[a-z0-9-]{2,}$/.test(domain)
  ) {
    return null;
  }
  return `${local}@${domain}`;
}
