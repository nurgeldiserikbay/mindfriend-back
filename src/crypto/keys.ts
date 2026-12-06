import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  randomBytes,
  randomInt,
  timingSafeEqual,
} from 'node:crypto';

function decodeKey(value: string): Buffer {
  const buf = Buffer.from(
    value,
    value.includes('-') || value.includes('_') ? 'base64url' : 'base64',
  );
  if (buf.length < 32) throw new Error('key must be at least 32 bytes');
  return buf;
}

/** Digest purposes keep one key from producing interchangeable digests. */
export type DigestPurpose =
  | 'email'
  | 'otp'
  | 'refresh'
  | 'credential'
  | 'operation'
  | 'request'
  | 'network'
  | 'cursor'
  | 'payload'
  | 'ledger'
  | 'ledger_checkpoint';

export class Keys {
  private readonly digestKey: Buffer;
  private readonly dataKey: Buffer;
  readonly accessKey: Buffer;

  constructor(digestKey: string, dataKey: string, accessKey: string) {
    this.digestKey = decodeKey(digestKey);
    this.dataKey = decodeKey(dataKey).subarray(0, 32);
    this.accessKey = decodeKey(accessKey);
  }

  digest(purpose: DigestPurpose, ...parts: string[]): Buffer {
    const h = createHmac('sha256', this.digestKey);
    h.update(purpose);
    for (const p of parts) {
      h.update('\0');
      h.update(p);
    }
    return h.digest();
  }

  /** AES-256-GCM, layout: version(1) | nonce(12) | ciphertext | tag(16). */
  seal(plaintext: Buffer, aad: string): Buffer {
    const nonce = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', this.dataKey, nonce);
    c.setAAD(Buffer.from(aad));
    const body = Buffer.concat([c.update(plaintext), c.final()]);
    return Buffer.concat([Buffer.from([1]), nonce, body, c.getAuthTag()]);
  }

  open(sealed: Buffer, aad: string): Buffer {
    if (sealed[0] !== 1) throw new Error('unknown ciphertext version');
    const nonce = sealed.subarray(1, 13);
    const tag = sealed.subarray(sealed.length - 16);
    const d = createDecipheriv('aes-256-gcm', this.dataKey, nonce);
    d.setAAD(Buffer.from(aad));
    d.setAuthTag(tag);
    return Buffer.concat([
      d.update(sealed.subarray(13, sealed.length - 16)),
      d.final(),
    ]);
  }
}

export const randomToken = (bytes = 32): string =>
  randomBytes(bytes).toString('base64url');

export const otpCode = (): string =>
  randomInt(0, 1_000_000).toString().padStart(6, '0');

export const safeEqual = (a: Buffer, b: Buffer): boolean =>
  a.length === b.length && timingSafeEqual(a, b);
