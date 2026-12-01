import { Pool, PoolClient, types } from 'pg';

types.setTypeParser(20, (v) => Number(v));

/** One admin credential (`mfa_api`), no access to the user database (ADR-04). */
export class Database {
  constructor(readonly pool: Pool) {}

  static connect(url: string): Database {
    return new Database(new Pool({ connectionString: url, max: 10 }));
  }

  async tx<T>(fn: (c: PoolClient) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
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

  close(): Promise<void> {
    return this.pool.end();
  }
}

export type Db = Pick<PoolClient, 'query'>;
