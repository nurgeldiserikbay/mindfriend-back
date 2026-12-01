import { Pool, PoolClient, types } from 'pg';

// Local dates stay ISO strings; numerics and feed cursors fit in a double.
types.setTypeParser(1082, (v) => v);
types.setTypeParser(1700, (v) => Number(v));
types.setTypeParser(20, (v) => Number(v));

/**
 * Two credentials, two pools (doc 47): the auth service may only call
 * scoped auth functions; the user runtime works under RLS with a
 * transaction-local owner set from a verified session.
 */
export class Database {
  constructor(
    readonly auth: Pool,
    readonly user: Pool,
  ) {}

  static connect(authUrl: string, userUrl: string): Database {
    return new Database(
      new Pool({ connectionString: authUrl, max: 10 }),
      new Pool({ connectionString: userUrl, max: 20 }),
    );
  }

  /** Runs [fn] in a transaction with `app.owner_id` set locally (PRIV-04). */
  async asOwner<T>(
    ownerId: string,
    fn: (client: PoolClient) => Promise<T>,
  ): Promise<T> {
    const client = await this.user.connect();
    try {
      await client.query('BEGIN');
      await client.query("SELECT set_config('app.owner_id', $1, true)", [
        ownerId,
      ]);
      const result = await fn(client);
      await client.query('COMMIT');
      return result;
    } catch (e) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw e;
    } finally {
      client.release();
    }
  }

  async close(): Promise<void> {
    await Promise.all([this.auth.end(), this.user.end()]);
  }
}
