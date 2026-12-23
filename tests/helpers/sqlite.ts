/**
 * Test-only SQLite adapter backed by Node 24's built-in `node:sqlite`.
 *
 * Implements the same minimal `exec(sql, ...bindings).toArray()` shape as
 * Cloudflare's `ctx.storage.sql`, so `QuotaDO` SQL statements are exercised
 * against a real SQLite engine (including the UPSERT statement).
 */

import { DatabaseSync } from "node:sqlite";

import {
  deserializeBucketState,
  type BucketQuotaState,
  type QuotaSqlCursor,
  type QuotaSqlStorage,
} from "../../packages/worker/src/quota-do";

type SqlTestValue = string | number | null | ArrayBuffer;

interface StateRow {
  bucket_id: string;
  state_json: string;
}

export class NodeSqliteStorage implements QuotaSqlStorage {
  private readonly db = new DatabaseSync(":memory:");
  /** Count of state upserts (INSERT ... ON CONFLICT) performed. */
  stateWrites = 0;

  exec<T extends Record<string, SqlTestValue>>(
    query: string,
    ...bindings: SqlTestValue[]
  ): QuotaSqlCursor<T> {
    const trimmed = query.trim();
    if (/^select\b/i.test(trimmed)) {
      const rows = this.db.prepare(query).all(...bindings) as T[];
      return { toArray: () => rows };
    }
    if (/^insert\b/i.test(trimmed)) {
      this.stateWrites += 1;
    }
    this.db.prepare(query).run(...bindings);
    return { toArray: () => [] };
  }

  /** Read the persisted JSON state for a bucket (test inspection only). */
  getBucketState(bucketId: string): BucketQuotaState | null {
    const rows = this.db
      .prepare("SELECT bucket_id, state_json FROM bucket_state WHERE bucket_id = ?")
      .all(bucketId) as unknown as StateRow[];
    const row = rows[0];
    if (row === undefined) {
      return null;
    }
    return deserializeBucketState(row.state_json);
  }

  /** Count rows currently stored in `bucket_state`. */
  rowCount(): number {
    const rows = this.db
      .prepare("SELECT COUNT(*) AS count FROM bucket_state")
      .all() as Array<{ count: number }>;
    return rows[0]?.count ?? 0;
  }
}
