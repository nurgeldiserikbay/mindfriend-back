import { createHmac } from 'node:crypto';
import { safeEqual } from './keys';

export interface AccessClaims {
  sub: string;
  sid: string;
  did: string;
  iat: number;
  exp: number;
}

const b64 = (v: object | Buffer) =>
  (Buffer.isBuffer(v) ? v : Buffer.from(JSON.stringify(v))).toString(
    'base64url',
  );
const HEADER = b64({ alg: 'HS256', typ: 'JWT' });

/** Minimal HS256 JWT; only this exact header is accepted. */
export function signAccess(key: Buffer, claims: AccessClaims): string {
  const body = `${HEADER}.${b64(claims)}`;
  return `${body}.${b64(createHmac('sha256', key).update(body).digest())}`;
}

export function verifyAccess(
  key: Buffer,
  token: string,
  nowSeconds: number,
): AccessClaims | null {
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== HEADER) return null;
  const expected = createHmac('sha256', key)
    .update(`${parts[0]}.${parts[1]}`)
    .digest();
  if (!safeEqual(expected, Buffer.from(parts[2]!, 'base64url'))) return null;
  try {
    const c = JSON.parse(
      Buffer.from(parts[1]!, 'base64url').toString(),
    ) as AccessClaims;
    if (typeof c.exp !== 'number' || c.exp <= nowSeconds) return null;
    if (![c.sub, c.sid, c.did].every((v) => typeof v === 'string')) return null;
    return c;
  } catch {
    return null;
  }
}
