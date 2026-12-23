/**
 * `QuotaDO` and pure soft session-window accounting for Vivere.
 *
 * Responsibility:
 * - Provide `evaluateQuotaCheck`, a pure state transition implementing lazy
 *   Monday 00:00 local-time resets and per-device soft session-window billing
 *   against a shared per-bucket weekly quota.
 * - Provide `QuotaDO`, a single-instance SQLite-backed Durable Object class
 *   that serializes all quota updates and persists bucket state through
 *   `ctx.storage.sql`.
 *
 * Invariants:
 * - **Strong consistency (NFR-4):** the Worker routes every tracked query to
 *   the single Durable Object instance `QUOTA_DO.idFromName("global")`.
 *   Durable Object request handling is serialized for this instance, and all
 *   SQLite reads/writes in `checkQuota` are synchronous, so concurrent
 *   requests from different devices cannot lose updates.
 * - **Lazy reset (FR-8):** a week rollover is detected on demand whenever
 *   `nowMs >= nextResetMs`. No alarms or scheduled jobs are required. The
 *   reset is persisted immediately.
 * - **Shared quota across devices:** `usedMs` is bucket-wide; only
 *   `sessions[deviceId].lastSeenMs` is per device.
 * - **Throttled persistence (NFR-2):** dirty state is flushed to SQLite at
 *   most once every `QUOTA_PERSIST_INTERVAL_MS`, except that a week reset or
 *   the transition into exhaustion is flushed immediately.
 * - **Privacy (NFR-3 / FR-5):** the DO's fetch/check interface returns only
 *   `{ allowed: boolean }`. It never exposes `usedMs`, remaining quota,
 *   domains, or tokens in responses or logs.
 * - Runtime-agnostic structural storage types keep this module directly
 *   testable under Node/Vitest while remaining compatible with the Cloudflare
 *   `DurableObjectState`/`SqlStorage` runtime shapes.
 */

import {
  DEFAULT_CONFIG,
  getWeekWindow,
  type QuotaBucket,
  type VivereConfig,
} from "@vivere/config";

/** Single global Durable Object name used by the Worker binding. */
export const QUOTA_DO_NAME = "global" as const;

/** Minimum interval (ms) between throttled state flushes to SQLite. */
export const QUOTA_PERSIST_INTERVAL_MS = 15_000;

/** Per-device session marker stored in a bucket's state. */
export interface DeviceSessionState {
  /** Epoch ms of the most recent tracked query for this device. */
  readonly lastSeenMs: number;
}

/**
 * Durable state for one quota bucket.
 *
 * `weekStartMs` and `nextResetMs` always describe the current local week
 * window, `usedMs` is shared across all devices, and `sessions` tracks the
 * last-seen timestamp per device for soft session-window billing.
 */
export interface BucketQuotaState {
  /** Monday 00:00:00.000 of the current week in the configured timezone. */
  readonly weekStartMs: number;
  /** Monday 00:00:00.000 of the next week (when a lazy reset is due). */
  readonly nextResetMs: number;
  /** Shared accumulated usage in milliseconds for this bucket. */
  readonly usedMs: number;
  /** Per-device active session markers, keyed by authenticated device ID. */
  readonly sessions: Record<string, DeviceSessionState>;
}

/** Result of applying one tracked-domain check to a bucket's state. */
export interface QuotaEvaluation {
  /** Whether the request is allowed to resolve normally. */
  readonly allowed: boolean;
  /** The next immutable bucket state (the previous state is never mutated). */
  readonly state: BucketQuotaState;
  /** True when the state differs from the supplied previous state. */
  readonly stateChanged: boolean;
  /** True when the lazy weekly reset ran during this evaluation. */
  readonly resetApplied: boolean;
  /**
   * True when this evaluation moved the bucket from within-quota to
   * exhausted (`usedMs >= quotaMs`). Callers must flush immediately.
   */
  readonly exhaustedTransition: boolean;
}

/** Minimal SQLite value union accepted by the Durable Object SQL API. */
type QuotaSqlValue = string | number | null | ArrayBuffer;

/** Minimal structural cursor returned by `SqlStorage.exec`. */
export interface QuotaSqlCursor<T extends Record<string, QuotaSqlValue>> {
  toArray(): T[];
}

/** Minimal structural `SqlStorage` slice used by `QuotaDO`. */
export interface QuotaSqlStorage {
  exec<T extends Record<string, QuotaSqlValue>>(
    query: string,
    ...bindings: QuotaSqlValue[]
  ): QuotaSqlCursor<T>;
}

/** Minimal structural `DurableObjectState` slice used by `QuotaDO`. */
export interface QuotaDurableObjectState {
  readonly storage: {
    readonly sql: QuotaSqlStorage;
  };
}

/** Response returned to the Worker; deliberately contains only `allowed`. */
export interface QuotaCheckResponse {
  readonly allowed: boolean;
}

interface BucketStateRow extends Record<string, QuotaSqlValue> {
  state_json: string;
}

/** Build a fresh week state for `nowMs` with zero usage and no sessions. */
function createFreshState(nowMs: number, timezone: string): BucketQuotaState {
  const window = getWeekWindow(nowMs, timezone);
  return {
    weekStartMs: window.weekStartMs,
    nextResetMs: window.nextResetMs,
    usedMs: 0,
    sessions: {},
  };
}

/** Clone a state object set (sessions and the outer object). */
function cloneState(state: BucketQuotaState): BucketQuotaState {
  const sessions: Record<string, DeviceSessionState> = {};
  for (const [deviceId, session] of Object.entries(state.sessions)) {
    sessions[deviceId] = { lastSeenMs: session.lastSeenMs };
  }
  return {
    weekStartMs: state.weekStartMs,
    nextResetMs: state.nextResetMs,
    usedMs: state.usedMs,
    sessions,
  };
}

/**
 * Pure state transition for one tracked-domain request.
 *
 * Algorithm (FR-6 / FR-8):
 * 1. If `previous` is absent, start a fresh state for the current week window.
 *    If `nowMs >= previous.nextResetMs`, lazily reset `usedMs = 0`, clear
 *    sessions, and advance the week window via `getWeekWindow`.
 * 2. If `usedMs >= quotaMs`, deny the request without changing sessions or
 *    adding usage (the quota is already exhausted).
 * 3. Otherwise bill the device:
 *    - first sighting, or inactivity gap strictly greater than `gapMs`:
 *      start a new session and add the full `tailMs` immediately;
 *    - active session (`gap <= gapMs`): add the elapsed gap
 *      (`min(gap, gapMs)`);
 *    - advance `sessions[deviceId].lastSeenMs` monotonically to
 *      `max(previous lastSeenMs, nowMs)` so clock rollback never rewinds it.
 * 4. Return `allowed = usedMs < quotaMs`.
 *
 * The previous state is treated as immutable; a new state object is returned
 * even when no accounting changed.
 */
export function evaluateQuotaCheck(
  previous: BucketQuotaState | null,
  bucket: QuotaBucket,
  deviceId: string,
  nowMs: number,
  timezone: string = DEFAULT_CONFIG.timezone,
): QuotaEvaluation {
  if (!Number.isFinite(nowMs)) {
    throw new Error("invalid_now_ms");
  }
  if (typeof deviceId !== "string" || deviceId.length === 0) {
    throw new Error("invalid_device_id");
  }

  const quotaMs = bucket.weeklyQuotaSeconds * 1000;
  const gapMs = bucket.session.gapSeconds * 1000;
  const tailMs = bucket.session.tailSeconds * 1000;

  let baseState: BucketQuotaState;
  let resetApplied = false;
  let stateChanged = false;

  if (previous === null) {
    // First ever query for this bucket: initialize the current week window.
    baseState = createFreshState(nowMs, timezone);
    stateChanged = true;
  } else if (nowMs >= previous.nextResetMs) {
    // Lazy Monday 00:00 reset: clear usage and all device sessions.
    baseState = createFreshState(nowMs, timezone);
    resetApplied = true;
    stateChanged = true;
  } else {
    baseState = cloneState(previous);
  }

  // Already exhausted (and not just reset): deny without touching sessions.
  if (baseState.usedMs >= quotaMs) {
    return {
      allowed: false,
      state: baseState,
      stateChanged,
      resetApplied,
      exhaustedTransition: false,
    };
  }

  const sessions: Record<string, DeviceSessionState> = {
    ...baseState.sessions,
  };
  const existing = Object.prototype.hasOwnProperty.call(sessions, deviceId)
    ? sessions[deviceId]
    : undefined;

  let usedMs = baseState.usedMs;
  if (existing === undefined) {
    // New session: charge the tail immediately so a single short visit counts.
    usedMs += tailMs;
    sessions[deviceId] = { lastSeenMs: nowMs };
    stateChanged = true;
  } else {
    // Clamp negative elapsed time (clock rollback) to zero so quota can never
    // be credited back by an NTP correction.
    const elapsedMs = Math.max(0, nowMs - existing.lastSeenMs);
    if (elapsedMs > gapMs) {
      // Inactivity gap exceeded GAP: previous session ended; start a new one.
      usedMs += tailMs;
      stateChanged = true;
    } else {
      // Active session: bill actual elapsed time up to GAP.
      const added = Math.min(elapsedMs, gapMs);
      if (added !== 0) {
        usedMs += added;
        stateChanged = true;
      }
    }
    // Never rewind lastSeenMs on an out-of-order/rolled-back clock: an older
    // `nowMs` must not overwrite a newer timestamp (which would double-bill
    // the same interval on the next in-order request).
    const nextLastSeen = Math.max(existing.lastSeenMs, nowMs);
    if (nextLastSeen !== existing.lastSeenMs) {
      sessions[deviceId] = { lastSeenMs: nextLastSeen };
      stateChanged = true;
    }
  }

  const nextState: BucketQuotaState = {
    weekStartMs: baseState.weekStartMs,
    nextResetMs: baseState.nextResetMs,
    usedMs,
    sessions,
  };
  const allowed = usedMs < quotaMs;
  const exhaustedTransition = !allowed;

  return {
    allowed,
    state: nextState,
    stateChanged,
    resetApplied,
    exhaustedTransition,
  };
}

/**
 * Validate and parse persisted bucket state JSON.
 *
 * Throws a static `invalid_bucket_state` error on any structural corruption
 * so the Worker fails closed rather than serving arbitrary quota values.
 */
export function deserializeBucketState(json: string): BucketQuotaState {
  let value: unknown;
  try {
    value = JSON.parse(json);
  } catch {
    throw new Error("invalid_bucket_state");
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("invalid_bucket_state");
  }
  const record = value as Record<string, unknown>;
  const weekStartMs = record.weekStartMs;
  const nextResetMs = record.nextResetMs;
  const usedMs = record.usedMs;
  const sessionsRaw = record.sessions;

  if (
    typeof weekStartMs !== "number" ||
    !Number.isFinite(weekStartMs) ||
    typeof nextResetMs !== "number" ||
    !Number.isFinite(nextResetMs) ||
    nextResetMs <= weekStartMs ||
    typeof usedMs !== "number" ||
    !Number.isFinite(usedMs) ||
    usedMs < 0 ||
    typeof sessionsRaw !== "object" ||
    sessionsRaw === null ||
    Array.isArray(sessionsRaw)
  ) {
    throw new Error("invalid_bucket_state");
  }

  const sessions: Record<string, DeviceSessionState> = {};
  for (const [deviceId, sessionRaw] of Object.entries(
    sessionsRaw as Record<string, unknown>,
  )) {
    if (
      typeof sessionRaw !== "object" ||
      sessionRaw === null ||
      Array.isArray(sessionRaw)
    ) {
      throw new Error("invalid_bucket_state");
    }
    const lastSeenMs = (sessionRaw as Record<string, unknown>).lastSeenMs;
    if (typeof lastSeenMs !== "number" || !Number.isFinite(lastSeenMs)) {
      throw new Error("invalid_bucket_state");
    }
    sessions[deviceId] = { lastSeenMs };
  }

  return { weekStartMs, nextResetMs, usedMs, sessions };
}

/** Serialize bucket state to canonical JSON for SQLite storage. */
export function serializeBucketState(state: BucketQuotaState): string {
  return JSON.stringify({
    weekStartMs: state.weekStartMs,
    nextResetMs: state.nextResetMs,
    usedMs: state.usedMs,
    sessions: state.sessions,
  });
}

/**
 * SQLite-backed Durable Object enforcing one shared weekly quota bucket set.
 *
 * The class intentionally uses a plain `(ctx, env)` constructor + `fetch()`
 * shape so it works as a classic module-worker Durable Object without
 * requiring runtime-only `cloudflare:workers` imports, and can be exercised
 * directly in Node/Vitest with a structural SQLite test double.
 */
export class QuotaDO {
  private readonly sql: QuotaSqlStorage;
  private readonly config: VivereConfig;
  private schemaReady = false;
  /** Lazy read-through cache populated on DO wake / first access per bucket. */
  private readonly cache = new Map<string, BucketQuotaState>();
  /** Buckets whose in-memory state has not yet been flushed to SQLite. */
  private readonly dirty = new Set<string>();
  /** Last SQLite flush timestamp per bucket (absent => flush first change). */
  private readonly lastPersistMs = new Map<string, number>();

  constructor(
    ctx: QuotaDurableObjectState,
    _env?: unknown,
    config: VivereConfig = DEFAULT_CONFIG,
  ) {
    this.sql = ctx.storage.sql;
    this.config = config;
  }

  /**
   * Worker-facing DO fetch endpoint.
   *
   * Accepts `POST /check` with JSON
   * `{ bucketId, deviceId, nowMs }` and returns only `{ allowed }`.
   * Any internal failure returns a generic 500 with an empty body; the
   * Worker maps that to a fail-closed `NXDOMAIN` and logs a static code.
   */
  async fetch(request: Request): Promise<Response> {
    let url: URL;
    try {
      url = new URL(request.url);
    } catch {
      return new Response(null, { status: 400 });
    }
    if (url.pathname !== "/check") {
      return new Response(null, { status: 404 });
    }
    if (request.method !== "POST") {
      return new Response(null, { status: 405, headers: { allow: "POST" } });
    }

    let payload: unknown;
    try {
      payload = await request.json();
    } catch {
      return new Response(null, { status: 400 });
    }
    if (typeof payload !== "object" || payload === null) {
      return new Response(null, { status: 400 });
    }
    const record = payload as Record<string, unknown>;
    const bucketId = record.bucketId;
    const deviceId = record.deviceId;
    const nowMs = record.nowMs;
    if (
      typeof bucketId !== "string" ||
      bucketId.length === 0 ||
      typeof deviceId !== "string" ||
      deviceId.length === 0 ||
      typeof nowMs !== "number" ||
      !Number.isFinite(nowMs)
    ) {
      return new Response(null, { status: 400 });
    }

    try {
      const result = this.checkQuota(bucketId, deviceId, nowMs);
      return new Response(JSON.stringify({ allowed: result.allowed }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    } catch {
      // Never log or return internal details; the Worker fails closed.
      return new Response(null, { status: 500 });
    }
  }

  /**
   * Evaluate and apply one tracked query, updating in-memory state and
   * persisting according to the write-throttle policy.
   *
   * Returns only `{ allowed }`; callers must never expose usage information.
   */
  checkQuota(
    bucketId: string,
    deviceId: string,
    nowMs: number,
  ): QuotaCheckResponse {
    this.ensureSchema();

    const bucket = this.config.buckets.find((b) => b.id === bucketId);
    if (bucket === undefined) {
      throw new Error("unknown_bucket");
    }

    let previous: BucketQuotaState | null;
    if (this.cache.has(bucketId)) {
      previous = this.cache.get(bucketId) ?? null;
    } else {
      // Lazily load persisted state on DO wake / first bucket access.
      previous = this.loadState(bucketId);
    }

    const evaluation = evaluateQuotaCheck(
      previous,
      bucket,
      deviceId,
      nowMs,
      this.config.timezone,
    );

    this.cache.set(bucketId, evaluation.state);
    if (evaluation.stateChanged) {
      this.dirty.add(bucketId);
    }

    if (this.dirty.has(bucketId)) {
      const lastPersist = this.lastPersistMs.get(bucketId);
      const throttleElapsed =
        lastPersist === undefined ||
        nowMs - lastPersist >= QUOTA_PERSIST_INTERVAL_MS;
      // Reset and exhaustion transitions are flushed immediately regardless
      // of the normal 15 s write throttle. The first dirty write after DO wake
      // also flushes because `lastPersist` is undefined.
      const immediateFlush =
        evaluation.resetApplied || evaluation.exhaustedTransition;
      if (immediateFlush || throttleElapsed) {
        this.persistState(bucketId, evaluation.state);
        this.lastPersistMs.set(bucketId, nowMs);
        this.dirty.delete(bucketId);
      }
    }

    return { allowed: evaluation.allowed };
  }

  /** Create the SQLite table on first use (lazy on DO wake). */
  private ensureSchema(): void {
    if (this.schemaReady) {
      return;
    }
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS bucket_state (bucket_id TEXT PRIMARY KEY, state_json TEXT NOT NULL)",
    );
    this.schemaReady = true;
  }

  /** Read one bucket row from SQLite; missing rows return `null`. */
  private loadState(bucketId: string): BucketQuotaState | null {
    const rows = this.sql
      .exec<BucketStateRow>(
        "SELECT state_json FROM bucket_state WHERE bucket_id = ?",
        bucketId,
      )
      .toArray();
    if (rows.length === 0) {
      return null;
    }
    const row = rows[0];
    if (row === undefined) {
      return null;
    }
    return deserializeBucketState(row.state_json);
  }

  /** Upsert one bucket's JSON state into SQLite. */
  private persistState(bucketId: string, state: BucketQuotaState): void {
    this.sql.exec(
      "INSERT INTO bucket_state (bucket_id, state_json) VALUES (?, ?) " +
        "ON CONFLICT(bucket_id) DO UPDATE SET state_json = excluded.state_json",
      bucketId,
      serializeBucketState(state),
    );
  }
}
