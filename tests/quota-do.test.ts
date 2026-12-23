import { describe, expect, it } from "vitest";

import {
  DEFAULT_CONFIG,
  getWeekWindow,
  type QuotaBucket,
  type VivereConfig,
} from "@vivere/config";

import {
  QUOTA_PERSIST_INTERVAL_MS,
  QuotaDO,
  deserializeBucketState,
  evaluateQuotaCheck,
  serializeBucketState,
  type BucketQuotaState,
} from "../packages/worker/src/quota-do";
import { manilaMs } from "./helpers/dns";
import { NodeSqliteStorage } from "./helpers/sqlite";

const SOCIAL = DEFAULT_CONFIG.buckets[0]!;
const TIMEZONE = DEFAULT_CONFIG.timezone;

/** Monday 2026-01-05 12:00 Asia/Manila (inside week Jan 5 -> Jan 12). */
const T0 = manilaMs(2026, 1, 5, 12, 0, 0);

const QUOTA_MS = SOCIAL.weeklyQuotaSeconds * 1000;
const GAP_MS = SOCIAL.session.gapSeconds * 1000;
const TAIL_MS = SOCIAL.session.tailSeconds * 1000;

function makeState(
  usedMs: number,
  sessions: BucketQuotaState["sessions"] = {},
  nowMs: number = T0,
): BucketQuotaState {
  const window = getWeekWindow(nowMs, TIMEZONE);
  return {
    weekStartMs: window.weekStartMs,
    nextResetMs: window.nextResetMs,
    usedMs,
    sessions,
  };
}

function makeDo(
  sql: NodeSqliteStorage,
  config: VivereConfig = DEFAULT_CONFIG,
): QuotaDO {
  return new QuotaDO({ storage: { sql } }, {}, config);
}

function withQuotaSeconds(weeklyQuotaSeconds: number): VivereConfig {
  const bucket: QuotaBucket = { ...SOCIAL, weeklyQuotaSeconds };
  return { ...DEFAULT_CONFIG, buckets: [bucket] };
}

describe("evaluateQuotaCheck (pure accounting)", () => {
  it("initializes a fresh week and charges TAIL for a new device session", () => {
    const result = evaluateQuotaCheck(
      null,
      SOCIAL,
      "laptop",
      T0,
      TIMEZONE,
    );
    const window = getWeekWindow(T0, TIMEZONE);

    expect(result.allowed).toBe(true);
    expect(result.resetApplied).toBe(false);
    expect(result.exhaustedTransition).toBe(false);
    expect(result.stateChanged).toBe(true);
    expect(result.state.weekStartMs).toBe(window.weekStartMs);
    expect(result.state.nextResetMs).toBe(window.nextResetMs);
    expect(result.state.usedMs).toBe(TAIL_MS);
    expect(result.state.sessions).toEqual({
      laptop: { lastSeenMs: T0 },
    });
  });

  it("bills active session elapsed time and starts a new session past GAP", () => {
    const first = evaluateQuotaCheck(null, SOCIAL, "laptop", T0, TIMEZONE);
    expect(first.state.usedMs).toBe(TAIL_MS);

    // Active session within GAP: add exact elapsed ms.
    const secondAt = T0 + 120_000;
    const second = evaluateQuotaCheck(
      first.state,
      SOCIAL,
      "laptop",
      secondAt,
      TIMEZONE,
    );
    expect(second.allowed).toBe(true);
    expect(second.state.usedMs).toBe(TAIL_MS + 120_000);
    expect(second.state.sessions.laptop?.lastSeenMs).toBe(secondAt);

    // Exactly GAP is still an active session (strict `>` resets sessions).
    const thirdAt = secondAt + GAP_MS;
    const third = evaluateQuotaCheck(
      second.state,
      SOCIAL,
      "laptop",
      thirdAt,
      TIMEZONE,
    );
    expect(third.state.usedMs).toBe(TAIL_MS + 120_000 + GAP_MS);

    // One ms past GAP starts a new session: charge TAIL, not GAP + 1.
    const fourthAt = thirdAt + GAP_MS + 1;
    const fourth = evaluateQuotaCheck(
      third.state,
      SOCIAL,
      "laptop",
      fourthAt,
      TIMEZONE,
    );
    expect(fourth.allowed).toBe(true);
    expect(fourth.state.usedMs).toBe(
      TAIL_MS + 120_000 + GAP_MS + TAIL_MS,
    );
    expect(fourth.state.sessions.laptop?.lastSeenMs).toBe(fourthAt);
  });

  it("shares 4h bucket usage across devices while keeping per-device sessions", () => {
    const laptop1 = evaluateQuotaCheck(null, SOCIAL, "laptop", T0, TIMEZONE);
    expect(laptop1.state.usedMs).toBe(45_000);

    // A second device starts its own session and charges its own TAIL.
    const phone1 = evaluateQuotaCheck(
      laptop1.state,
      SOCIAL,
      "phone1",
      T0 + 60_000,
      TIMEZONE,
    );
    expect(phone1.allowed).toBe(true);
    expect(phone1.state.usedMs).toBe(90_000);
    expect(phone1.state.sessions).toEqual({
      laptop: { lastSeenMs: T0 },
      phone1: { lastSeenMs: T0 + 60_000 },
    });

    // Laptop activity inside GAP adds elapsed time against the shared total.
    const laptop2 = evaluateQuotaCheck(
      phone1.state,
      SOCIAL,
      "laptop",
      T0 + 120_000,
      TIMEZONE,
    );
    expect(laptop2.allowed).toBe(true);
    expect(laptop2.state.usedMs).toBe(210_000);
    expect(laptop2.state.sessions.laptop?.lastSeenMs).toBe(T0 + 120_000);
    expect(laptop2.state.sessions.phone1?.lastSeenMs).toBe(T0 + 60_000);

    // Laptop gap > GAP starts a new session while phone1 session is untouched.
    const laptop3 = evaluateQuotaCheck(
      laptop2.state,
      SOCIAL,
      "laptop",
      T0 + 300_000,
      TIMEZONE,
    );
    expect(laptop3.allowed).toBe(true);
    expect(laptop3.state.usedMs).toBe(255_000);
    expect(laptop3.state.sessions.laptop?.lastSeenMs).toBe(T0 + 300_000);
    expect(laptop3.state.sessions.phone1?.lastSeenMs).toBe(T0 + 60_000);
    expect(laptop3.state.usedMs).toBeLessThan(QUOTA_MS);
  });

  it("denies once exhausted, flags the exhaustion transition, and does not mutate previous state", () => {
    const config = withQuotaSeconds(90);
    const bucket = config.buckets[0]!;

    const first = evaluateQuotaCheck(null, bucket, "laptop", T0, TIMEZONE);
    expect(first.allowed).toBe(true);
    expect(first.exhaustedTransition).toBe(false);
    expect(first.state.usedMs).toBe(45_000);

    const second = evaluateQuotaCheck(
      first.state,
      bucket,
      "phone1",
      T0,
      TIMEZONE,
    );
    expect(second.allowed).toBe(false);
    expect(second.exhaustedTransition).toBe(true);
    expect(second.state.usedMs).toBe(90_000);

    // Exhausted state returns immediately without changing sessions/usage.
    const beforeSnapshot = serializeBucketState(second.state);
    const third = evaluateQuotaCheck(
      second.state,
      bucket,
      "laptop",
      T0 + 100_000,
      TIMEZONE,
    );
    expect(third.allowed).toBe(false);
    expect(third.exhaustedTransition).toBe(false);
    expect(third.stateChanged).toBe(false);
    expect(serializeBucketState(second.state)).toBe(beforeSnapshot);
    expect(third.state.usedMs).toBe(90_000);
    expect(third.state.sessions.laptop?.lastSeenMs).toBe(T0);

    // Pure transition must never mutate the supplied previous object.
    const prev = makeState(0);
    const prevSnapshot = serializeBucketState(prev);
    evaluateQuotaCheck(prev, SOCIAL, "laptop", T0, TIMEZONE);
    expect(serializeBucketState(prev)).toBe(prevSnapshot);
  });

  it("does not rewind lastSeenMs or double-bill on out-of-order/rollback timestamps", () => {
    const first = evaluateQuotaCheck(null, SOCIAL, "laptop", T0, TIMEZONE);
    expect(first.state.usedMs).toBe(TAIL_MS);

    // Clock rolls back 60s: must be a no-op, keeping lastSeen at T0.
    const rolledBackAt = T0 - 60_000;
    const rolledBack = evaluateQuotaCheck(
      first.state,
      SOCIAL,
      "laptop",
      rolledBackAt,
      TIMEZONE,
    );
    expect(rolledBack.allowed).toBe(true);
    expect(rolledBack.resetApplied).toBe(false);
    expect(rolledBack.stateChanged).toBe(false);
    expect(rolledBack.state.usedMs).toBe(TAIL_MS);
    expect(rolledBack.state.sessions.laptop?.lastSeenMs).toBe(T0);

    // Next in-order request only bills its real forward interval (+10s), not
    // a re-billed gap caused by a rewound lastSeenMs.
    const nextAt = T0 + 10_000;
    const next = evaluateQuotaCheck(
      rolledBack.state,
      SOCIAL,
      "laptop",
      nextAt,
      TIMEZONE,
    );
    expect(next.allowed).toBe(true);
    expect(next.stateChanged).toBe(true);
    expect(next.state.usedMs).toBe(TAIL_MS + 10_000);
    expect(next.state.sessions.laptop?.lastSeenMs).toBe(nextAt);

    // Repeated identical timestamp is also a no-op.
    const same = evaluateQuotaCheck(
      next.state,
      SOCIAL,
      "laptop",
      nextAt,
      TIMEZONE,
    );
    expect(same.stateChanged).toBe(false);
    expect(same.state.usedMs).toBe(TAIL_MS + 10_000);
    expect(same.state.sessions.laptop?.lastSeenMs).toBe(nextAt);

    // An out-of-order timestamp after a long forward gap must not rewind
    // lastSeen or start a spurious new session.
    const later = evaluateQuotaCheck(
      next.state,
      SOCIAL,
      "laptop",
      nextAt + GAP_MS + 1,
      TIMEZONE,
    );
    expect(later.state.usedMs).toBe(TAIL_MS + 10_000 + TAIL_MS);
    const outOfOrder = evaluateQuotaCheck(
      later.state,
      SOCIAL,
      "laptop",
      nextAt,
      TIMEZONE,
    );
    expect(outOfOrder.stateChanged).toBe(false);
    expect(outOfOrder.state.usedMs).toBe(later.state.usedMs);
    expect(outOfOrder.state.sessions.laptop?.lastSeenMs).toBe(
      nextAt + GAP_MS + 1,
    );
  });

  it("lazily resets on Monday 00:00 Asia/Manila and unblocks exhausted quota", () => {
    const sundayBefore = manilaMs(2026, 1, 11, 23, 59, 30);
    const sundayLast = manilaMs(2026, 1, 11, 23, 59, 59, 999);
    const mondayBoundary = manilaMs(2026, 1, 12, 0, 0, 0);
    const nextMonday = manilaMs(2026, 1, 19, 0, 0, 0);

    const exhausted = makeState(
      QUOTA_MS,
      {
        laptop: { lastSeenMs: sundayBefore },
        phone1: { lastSeenMs: sundayBefore },
      },
      sundayBefore,
    );
    expect(getWeekWindow(sundayBefore, TIMEZONE).nextResetMs).toBe(
      mondayBoundary,
    );

    // Sunday 23:59:59.999 still belongs to the ending week and stays blocked.
    const stillBlocked = evaluateQuotaCheck(
      exhausted,
      SOCIAL,
      "pc",
      sundayLast,
      TIMEZONE,
    );
    expect(stillBlocked.allowed).toBe(false);
    expect(stillBlocked.resetApplied).toBe(false);
    expect(stillBlocked.state.usedMs).toBe(QUOTA_MS);
    expect(stillBlocked.state.sessions.pc).toBeUndefined();

    // Exactly Monday 00:00 belongs to the new week: reset clears usage/sessions.
    const reset = evaluateQuotaCheck(
      exhausted,
      SOCIAL,
      "pc",
      mondayBoundary,
      TIMEZONE,
    );
    expect(reset.allowed).toBe(true);
    expect(reset.resetApplied).toBe(true);
    expect(reset.state.weekStartMs).toBe(mondayBoundary);
    expect(reset.state.nextResetMs).toBe(nextMonday);
    // New week starts fresh, then the current request charges its own TAIL.
    expect(reset.state.usedMs).toBe(TAIL_MS);
    expect(reset.state.sessions).toEqual({
      pc: { lastSeenMs: mondayBoundary },
    });
  });

  it("serializes and validates persisted state defensively", () => {
    const state = makeState(1234, { laptop: { lastSeenMs: T0 } });
    expect(deserializeBucketState(serializeBucketState(state))).toEqual(state);
    expect(() => deserializeBucketState("{bad")).toThrow(
      "invalid_bucket_state",
    );
    expect(() => deserializeBucketState("[]")).toThrow("invalid_bucket_state");
    expect(() =>
      deserializeBucketState(
        JSON.stringify({
          weekStartMs: 10,
          nextResetMs: 5,
          usedMs: 0,
          sessions: {},
        }),
      ),
    ).toThrow("invalid_bucket_state");
    expect(() =>
      deserializeBucketState(
        JSON.stringify({
          weekStartMs: 1,
          nextResetMs: 2,
          usedMs: -1,
          sessions: {},
        }),
      ),
    ).toThrow("invalid_bucket_state");
    expect(() =>
      deserializeBucketState(
        JSON.stringify({
          weekStartMs: 1,
          nextResetMs: 2,
          usedMs: 0,
          sessions: { laptop: { lastSeenMs: "bad" } },
        }),
      ),
    ).toThrow("invalid_bucket_state");
  });
});

describe("QuotaDO SQLite persistence and throttling", () => {
  it("flushes the first dirty state immediately and then throttles to 15s", () => {
    const sql = new NodeSqliteStorage();
    const quota = makeDo(sql);

    expect(quota.checkQuota("social", "laptop", T0)).toEqual({
      allowed: true,
    });
    expect(sql.stateWrites).toBe(1);
    expect(sql.getBucketState("social")?.usedMs).toBe(TAIL_MS);

    // +5s: dirty in memory but below the 15s flush throttle.
    expect(
      quota.checkQuota("social", "laptop", T0 + 5_000),
    ).toEqual({ allowed: true });
    expect(sql.stateWrites).toBe(1);
    expect(sql.getBucketState("social")?.usedMs).toBe(TAIL_MS);

    // +15s: elapsed since last persist reaches interval -> flush latest state.
    expect(
      quota.checkQuota("social", "laptop", T0 + QUOTA_PERSIST_INTERVAL_MS),
    ).toEqual({ allowed: true });
    expect(sql.stateWrites).toBe(2);
    expect(sql.getBucketState("social")?.usedMs).toBe(
      TAIL_MS + QUOTA_PERSIST_INTERVAL_MS,
    );
  });

  it("lazily loads persisted state on a fresh DO wake and continues accounting", () => {
    const sql = new NodeSqliteStorage();
    const firstInstance = makeDo(sql);
    firstInstance.checkQuota("social", "laptop", T0);
    expect(sql.stateWrites).toBe(1);
    expect(sql.getBucketState("social")?.usedMs).toBe(TAIL_MS);

    // Simulate DO eviction/restart: new instance, same SQLite storage.
    const secondInstance = makeDo(sql);
    expect(
      secondInstance.checkQuota("social", "laptop", T0 + 10_000),
    ).toEqual({ allowed: true });
    expect(sql.stateWrites).toBe(2);
    const persisted = sql.getBucketState("social");
    expect(persisted?.usedMs).toBe(TAIL_MS + 10_000);
    expect(persisted?.sessions.laptop?.lastSeenMs).toBe(T0 + 10_000);
  });

  it("flushes immediately on lazy Monday reset even inside the 15s throttle", () => {
    const sql = new NodeSqliteStorage();
    const quota = makeDo(sql);

    // Sunday 23:59:55 -> Monday 00:00:05 is only 10s (< 15s throttle).
    const beforeReset = manilaMs(2026, 1, 11, 23, 59, 55);
    const afterReset = manilaMs(2026, 1, 12, 0, 0, 5);

    expect(quota.checkQuota("social", "laptop", beforeReset)).toEqual({
      allowed: true,
    });
    expect(sql.stateWrites).toBe(1);
    expect(sql.getBucketState("social")?.weekStartMs).toBe(
      manilaMs(2026, 1, 5, 0, 0, 0),
    );

    expect(quota.checkQuota("social", "laptop", afterReset)).toEqual({
      allowed: true,
    });
    // Reset bypasses throttle -> immediate flush.
    expect(sql.stateWrites).toBe(2);
    const persisted = sql.getBucketState("social");
    expect(persisted?.weekStartMs).toBe(manilaMs(2026, 1, 12, 0, 0, 0));
    expect(persisted?.usedMs).toBe(TAIL_MS);
    expect(persisted?.sessions).toEqual({
      laptop: { lastSeenMs: afterReset },
    });
  });

  it("flushes immediately when quota transitions to exhausted inside the throttle", () => {
    const sql = new NodeSqliteStorage();
    const config = withQuotaSeconds(60);
    const quota = makeDo(sql, config);

    expect(quota.checkQuota("social", "laptop", T0)).toEqual({
      allowed: true,
    });
    expect(sql.stateWrites).toBe(1);
    expect(sql.getBucketState("social")?.usedMs).toBe(45_000);

    // +1s (<15s throttle): second device pushes usage to 90s >= 60s quota.
    expect(
      quota.checkQuota("social", "phone1", T0 + 1_000),
    ).toEqual({ allowed: false });
    expect(sql.stateWrites).toBe(2);
    expect(sql.getBucketState("social")?.usedMs).toBe(90_000);

    // Already exhausted: no state change => no additional SQLite write.
    expect(
      quota.checkQuota("social", "phone1", T0 + 2_000),
    ).toEqual({ allowed: false });
    expect(sql.stateWrites).toBe(2);
  });

  it("exposes only { allowed } over the internal DO fetch endpoint", async () => {
    const sql = new NodeSqliteStorage();
    const quota = makeDo(sql);

    const response = await quota.fetch(
      new Request("https://quota-do.internal/check", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          bucketId: "social",
          deviceId: "laptop",
          nowMs: T0,
        }),
      }),
    );
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/json");
    const payload = (await response.json()) as Record<string, unknown>;
    expect(payload).toEqual({ allowed: true });
    expect(Object.keys(payload)).toEqual(["allowed"]);
    expect(JSON.stringify(payload)).not.toContain("usedMs");
    expect(JSON.stringify(payload)).not.toContain("remaining");

    const wrongPath = await quota.fetch(new Request("https://quota-do.internal/other"));
    expect(wrongPath.status).toBe(404);

    const wrongMethod = await quota.fetch(
      new Request("https://quota-do.internal/check", { method: "GET" }),
    );
    expect(wrongMethod.status).toBe(405);

    const badBody = await quota.fetch(
      new Request("https://quota-do.internal/check", {
        method: "POST",
        body: "not-json",
      }),
    );
    expect(badBody.status).toBe(400);

    const unknownBucket = await quota.fetch(
      new Request("https://quota-do.internal/check", {
        method: "POST",
        body: JSON.stringify({
          bucketId: "missing",
          deviceId: "laptop",
          nowMs: T0,
        }),
      }),
    );
    expect(unknownBucket.status).toBe(500);
    expect(await unknownBucket.text()).toBe("");
  });
});
