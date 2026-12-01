/**
 * Fixed-window limiter keyed by a digest (never a raw address). Per
 * instance only; thresholds are proposed and need security review (doc 27).
 */
export class RateLimiter {
  private readonly hits = new Map<string, { start: number; count: number }>();

  constructor(
    private readonly limit: number,
    private readonly windowMs: number,
    private readonly now: () => number = Date.now,
  ) {}

  /** Returns seconds to wait, or 0 when allowed. */
  take(key: string): number {
    const t = this.now();
    const e = this.hits.get(key);
    if (!e || t - e.start >= this.windowMs) {
      this.hits.set(key, { start: t, count: 1 });
      if (this.hits.size > 50_000) this.sweep(t);
      return 0;
    }
    if (e.count >= this.limit)
      return Math.ceil((e.start + this.windowMs - t) / 1000);
    e.count++;
    return 0;
  }

  private sweep(t: number) {
    for (const [k, v] of this.hits)
      if (t - v.start >= this.windowMs) this.hits.delete(k);
  }
}
