import { appendFile, mkdir } from 'node:fs/promises';
import { join } from 'node:path';

/** Delivery of one-time codes. Provider choice is an owner decision. */
export interface OtpMailer {
  sendCode(email: string, code: string): Promise<void>;
}

export const OTP_MAILER = Symbol('OTP_MAILER');

/**
 * Development and test only: writes to a local outbox file that is never
 * logged or shipped. Refused in production by config.
 */
export class OutboxMailer implements OtpMailer {
  constructor(private readonly dir: string) {}

  async sendCode(email: string, code: string): Promise<void> {
    await mkdir(this.dir, { recursive: true });
    await appendFile(
      join(this.dir, 'otp.jsonl'),
      `${JSON.stringify({ email, code, at: new Date().toISOString() })}\n`,
      { mode: 0o600 },
    );
  }
}

/** In-memory mailer for tests. */
export class MemoryMailer implements OtpMailer {
  readonly sent: { email: string; code: string }[] = [];
  fail = false;

  async sendCode(email: string, code: string): Promise<void> {
    if (this.fail) throw new Error('delivery failed');
    this.sent.push({ email, code });
  }

  lastCodeFor(email: string): string | undefined {
    return [...this.sent].reverse().find((m) => m.email === email)?.code;
  }
}
