import { describe, expect, it } from "vitest";

import {
  ConfigValidationError,
  DEFAULT_CONFIG,
  getWeekWindow,
  matchBucket,
  normalizeDomain,
  validateConfig,
  type QuotaBucket,
  type VivereConfig,
} from "@vivere/config";

function cloneDefault(): VivereConfig {
  return JSON.parse(JSON.stringify(DEFAULT_CONFIG)) as VivereConfig;
}

/** Convert an Asia/Tokyo wall-clock date/time (UTC+9, no DST) to epoch ms. */
function tokyoMs(
  year: number,
  month: number,
  day: number,
  hour = 0,
  minute = 0,
  second = 0,
  ms = 0,
): number {
  return Date.UTC(year, month - 1, day, hour - 9, minute, second, ms);
}

describe("normalizeDomain", () => {
  it("lowercases, trims, and strips trailing dots", () => {
    expect(normalizeDomain("  X.COM. ")).toBe("x.com");
    expect(normalizeDomain("Api.Reddit.Com...")).toBe("api.reddit.com");
    expect(normalizeDomain("t.co.")).toBe("t.co");
    expect(normalizeDomain("notx.com")).toBe("notx.com");
    expect(normalizeDomain("...")).toBe("");
  });
});

describe("matchBucket", () => {
  it("matches exact apex domains", () => {
    expect(matchBucket("x.com", DEFAULT_CONFIG)?.id).toBe("social");
    expect(matchBucket("reddit.com", DEFAULT_CONFIG)?.id).toBe("social");
    expect(matchBucket("tiktok.com", DEFAULT_CONFIG)?.id).toBe("social");
    expect(matchBucket("t.co", DEFAULT_CONFIG)?.id).toBe("social");
  });

  it("matches strict subdomains and nested subdomains", () => {
    expect(matchBucket("api.x.com", DEFAULT_CONFIG)?.id).toBe("social");
    expect(matchBucket("a.b.c.reddit.com", DEFAULT_CONFIG)?.id).toBe("social");
    expect(matchBucket("www.tiktok.com", DEFAULT_CONFIG)?.id).toBe("social");
    expect(matchBucket("vm.tiktok.com", DEFAULT_CONFIG)?.id).toBe("social");
    expect(matchBucket("p16-sign.tiktokcdn.com", DEFAULT_CONFIG)?.id).toBe("social");
    expect(matchBucket("www.redd.it", DEFAULT_CONFIG)?.id).toBe("social");
  });

  it("is case-insensitive and ignores trailing dots", () => {
    expect(matchBucket("API.X.COM.", DEFAULT_CONFIG)?.id).toBe("social");
    expect(matchBucket("Reddit.Com", DEFAULT_CONFIG)?.id).toBe("social");
  });

  it("does not false-positive on suffix traps", () => {
    expect(matchBucket("notx.com", DEFAULT_CONFIG)).toBeNull();
    expect(matchBucket("myx.com", DEFAULT_CONFIG)).toBeNull();
    expect(matchBucket("x.com.evil.example", DEFAULT_CONFIG)).toBeNull();
    expect(matchBucket("notreddit.com", DEFAULT_CONFIG)).toBeNull();
    expect(matchBucket("nottiktok.com", DEFAULT_CONFIG)).toBeNull();
    expect(matchBucket("xcom", DEFAULT_CONFIG)).toBeNull();
  });

  it("returns null for untracked and empty domains", () => {
    expect(matchBucket("example.com", DEFAULT_CONFIG)).toBeNull();
    expect(matchBucket("", DEFAULT_CONFIG)).toBeNull();
    expect(matchBucket("   . ", DEFAULT_CONFIG)).toBeNull();
  });

  it("returns the first matching bucket and supports multiple buckets", () => {
    const custom: VivereConfig = {
      ...DEFAULT_CONFIG,
      buckets: [
        {
          id: "first",
          weeklyQuotaSeconds: 60,
          session: { gapSeconds: 30, tailSeconds: 10 },
          domains: ["example.com"],
        },
        {
          id: "second",
          weeklyQuotaSeconds: 120,
          session: { gapSeconds: 30, tailSeconds: 10 },
          domains: ["example.com", "other.org"],
        },
      ],
    };
    expect(matchBucket("sub.example.com", custom)?.id).toBe("first");
    expect(matchBucket("other.org", custom)?.id).toBe("second");
  });
});

describe("validateConfig", () => {
  it("accepts the default configuration", () => {
    expect(() => validateConfig(DEFAULT_CONFIG)).not.toThrow();
    expect(DEFAULT_CONFIG.timezone).toBe("UTC");
    expect(DEFAULT_CONFIG.upstreamDohUrl).toBe("https://1.1.1.1/dns-query");
    expect(DEFAULT_CONFIG.trackedPositiveTtlSeconds).toBe(60);
    expect(DEFAULT_CONFIG.blockedNegativeTtlSeconds).toBe(45);
    expect(DEFAULT_CONFIG.buckets).toHaveLength(1);
    const social = DEFAULT_CONFIG.buckets[0] as QuotaBucket;
    expect(social.id).toBe("social");
    expect(social.weeklyQuotaSeconds).toBe(14_400);
    expect(social.session).toEqual({ gapSeconds: 150, tailSeconds: 45 });
    expect(social.domains).toContain("x.com");
    expect(social.domains).toContain("reddit.com");
    expect(social.domains).toContain("tiktok.com");
  });

  it("accepts a custom valid configuration", () => {
    const custom = cloneDefault();
    const replaced: VivereConfig = {
      ...custom,
      timezone: "UTC",
      upstreamDohUrl: "https://dns.example.org/dns-query",
      trackedPositiveTtlSeconds: 30,
      blockedNegativeTtlSeconds: 30,
      buckets: [
        {
          id: "social",
          weeklyQuotaSeconds: 3600,
          session: { gapSeconds: 60, tailSeconds: 60 },
          domains: ["Example.COM.", "sub.example.org"],
        },
      ],
    };
    expect(() => validateConfig(replaced)).not.toThrow();
  });

  it("rejects invalid IANA timezones", () => {
    expect(() =>
      validateConfig({ ...cloneDefault(), timezone: "Not/A_Zone" }),
    ).toThrow(ConfigValidationError);
    expect(() =>
      validateConfig({ ...cloneDefault(), timezone: "" }),
    ).toThrow(ConfigValidationError);
  });

  it("rejects invalid upstream DoH URLs", () => {
    expect(() =>
      validateConfig({ ...cloneDefault(), upstreamDohUrl: "" }),
    ).toThrow(ConfigValidationError);
    expect(() =>
      validateConfig({ ...cloneDefault(), upstreamDohUrl: "not a url" }),
    ).toThrow(ConfigValidationError);
    expect(() =>
      validateConfig({
        ...cloneDefault(),
        upstreamDohUrl: "http://1.1.1.1/dns-query",
      }),
    ).toThrow(ConfigValidationError);
  });

  it("rejects non-positive or non-integer TTL bounds", () => {
    for (const value of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() =>
        validateConfig({ ...cloneDefault(), trackedPositiveTtlSeconds: value }),
      ).toThrow(ConfigValidationError);
      expect(() =>
        validateConfig({
          ...cloneDefault(),
          blockedNegativeTtlSeconds: value,
        }),
      ).toThrow(ConfigValidationError);
    }
  });

  it("rejects empty buckets and invalid quotas/session windows", () => {
    expect(() =>
      validateConfig({ ...cloneDefault(), buckets: [] }),
    ).toThrow(ConfigValidationError);

    const base = cloneDefault();
    const bucket = base.buckets[0]!;
    const make = (patch: Partial<QuotaBucket>): VivereConfig => ({
      ...base,
      buckets: [{ ...bucket, ...patch }],
    });

    expect(() => validateConfig(make({ weeklyQuotaSeconds: 0 }))).toThrow(
      ConfigValidationError,
    );
    expect(() => validateConfig(make({ weeklyQuotaSeconds: -10 }))).toThrow(
      ConfigValidationError,
    );
    expect(() => validateConfig(make({ weeklyQuotaSeconds: 1.5 }))).toThrow(
      ConfigValidationError,
    );
    expect(() =>
      validateConfig(
        make({ session: { gapSeconds: 0, tailSeconds: 10 } }),
      ),
    ).toThrow(ConfigValidationError);
    expect(() =>
      validateConfig(
        make({ session: { gapSeconds: 60, tailSeconds: 0 } }),
      ),
    ).toThrow(ConfigValidationError);
    expect(() =>
      validateConfig(
        make({ session: { gapSeconds: 30, tailSeconds: 60 } }),
      ),
    ).toThrow(ConfigValidationError);
  });

  it("rejects empty domain lists and invalid domains", () => {
    const base = cloneDefault();
    const bucket = base.buckets[0]!;
    const make = (domains: string[]): VivereConfig => ({
      ...base,
      buckets: [{ ...bucket, domains }],
    });
    expect(() => validateConfig(make([]))).toThrow(ConfigValidationError);
    expect(() => validateConfig(make([" "]))).toThrow(ConfigValidationError);
    expect(() => validateConfig(make(["bad domain.com"]))).toThrow(
      ConfigValidationError,
    );
    expect(() => validateConfig(make(["a..b"]))).toThrow(
      ConfigValidationError,
    );
  });

  it("rejects duplicate bucket ids and duplicate normalized domains", () => {
    const base = cloneDefault();
    const bucket = base.buckets[0]!;
    expect(() =>
      validateConfig({
        ...base,
        buckets: [
          bucket,
          { ...bucket, domains: ["example.com"] },
        ],
      }),
    ).toThrow(ConfigValidationError);

    expect(() =>
      validateConfig({
        ...base,
        buckets: [
          { ...bucket, id: "a", domains: ["x.com", "X.COM."] },
        ],
      }),
    ).toThrow(ConfigValidationError);

    expect(() =>
      validateConfig({
        ...base,
        buckets: [
          { ...bucket, id: "a", domains: ["x.com"] },
          { ...bucket, id: "b", domains: ["x.com"] },
        ],
      }),
    ).toThrow(ConfigValidationError);
  });

  it("rejects nested/overlapping domains across different buckets", () => {
    const base = cloneDefault();
    const bucket = base.buckets[0]!;

    // Child before parent across buckets.
    expect(() =>
      validateConfig({
        ...base,
        buckets: [
          { ...bucket, id: "a", domains: ["a.example.com"] },
          { ...bucket, id: "b", domains: ["example.com"] },
        ],
      }),
    ).toThrow(ConfigValidationError);

    // Parent before child across buckets.
    expect(() =>
      validateConfig({
        ...base,
        buckets: [
          { ...bucket, id: "a", domains: ["example.com"] },
          { ...bucket, id: "b", domains: ["a.example.com"] },
        ],
      }),
    ).toThrow(ConfigValidationError);

    // Deep descendant overlap is also rejected.
    expect(() =>
      validateConfig({
        ...base,
        buckets: [
          { ...bucket, id: "a", domains: ["api.example.com"] },
          { ...bucket, id: "b", domains: ["v2.api.example.com"] },
        ],
      }),
    ).toThrow(ConfigValidationError);

    // Sibling subdomains and suffix traps (`notexample.com` vs
    // `example.com`) are label-boundary safe and not overlaps.
    expect(() =>
      validateConfig({
        ...base,
        buckets: [
          { ...bucket, id: "a", domains: ["a.example.com", "notexample.com"] },
          { ...bucket, id: "b", domains: ["b.example.com", "notexample.org"] },
        ],
      }),
    ).not.toThrow();
  });
});

describe("getWeekWindow", () => {
  it("computes mid-week window in Asia/Tokyo (UTC+9)", () => {
    // Wednesday 2025-01-08 12:34:56.789 Tokyo = 2025-01-08T03:34:56.789Z
    const now = tokyoMs(2025, 1, 8, 12, 34, 56, 789);
    const window = getWeekWindow(now, "Asia/Tokyo");
    // Monday 2025-01-06 00:00 Tokyo = Sunday 2025-01-05T15:00:00Z
    expect(window.weekStartMs).toBe(Date.UTC(2025, 0, 5, 15, 0, 0, 0));
    expect(window.nextResetMs).toBe(Date.UTC(2025, 0, 12, 15, 0, 0, 0));
    expect(window.weekStartMs).toBeLessThanOrEqual(now);
    expect(window.nextResetMs).toBeGreaterThan(now);
  });

  it("keeps Sunday 23:59:59.999 in the ending week", () => {
    const now = tokyoMs(2025, 1, 12, 23, 59, 59, 999); // Sunday 23:59:59.999 Tokyo
    const window = getWeekWindow(now, "Asia/Tokyo");
    expect(window.weekStartMs).toBe(Date.UTC(2025, 0, 5, 15, 0, 0, 0));
    expect(window.nextResetMs).toBe(Date.UTC(2025, 0, 12, 15, 0, 0, 0));
    expect(window.nextResetMs - now).toBe(1);
  });

  it("assigns exact Monday 00:00:00.000 to the new week", () => {
    const now = Date.UTC(2025, 0, 12, 15, 0, 0, 0); // Monday 00:00 Tokyo
    const window = getWeekWindow(now, "Asia/Tokyo");
    expect(window.weekStartMs).toBe(now);
    expect(window.nextResetMs).toBe(Date.UTC(2025, 0, 19, 15, 0, 0, 0));
  });

  it("assigns Monday 00:00:00.001 to the new week", () => {
    const now = Date.UTC(2025, 0, 12, 15, 0, 0, 1);
    const window = getWeekWindow(now, "Asia/Tokyo");
    expect(window.weekStartMs).toBe(Date.UTC(2025, 0, 12, 15, 0, 0, 0));
    expect(window.nextResetMs).toBe(Date.UTC(2025, 0, 19, 15, 0, 0, 0));
  });

  it("handles month and year boundaries (Jan 1 2025 is a Wednesday)", () => {
    const now = tokyoMs(2025, 1, 1, 9, 0, 0);
    const window = getWeekWindow(now, "Asia/Tokyo");
    // Week starts Monday 2024-12-30 00:00 Tokyo = 2024-12-29T15:00Z.
    expect(window.weekStartMs).toBe(Date.UTC(2024, 11, 29, 15, 0, 0, 0));
    expect(window.nextResetMs).toBe(Date.UTC(2025, 0, 5, 15, 0, 0, 0));
  });

  it("handles year boundaries at the exact Monday reset", () => {
    // Monday 2024-12-30 00:00 Tokyo is the start of the week containing Jan 1.
    const now = Date.UTC(2024, 11, 29, 15, 0, 0, 0);
    const window = getWeekWindow(now, "Asia/Tokyo");
    expect(window.weekStartMs).toBe(now);
    expect(window.nextResetMs).toBe(Date.UTC(2025, 0, 5, 15, 0, 0, 0));
  });

  it("handles DST timezone offsets correctly (America/New_York)", () => {
    // Week of Monday 2025-03-03 (EST, UTC-5) -> Monday 2025-03-10 (EDT, UTC-4).
    // DST starts Sunday 2025-03-09 at 02:00 local.
    const midWeek = Date.UTC(2025, 2, 5, 12, 0, 0); // Wed Mar 5 07:00 EST
    const window = getWeekWindow(midWeek, "America/New_York");
    expect(window.weekStartMs).toBe(Date.UTC(2025, 2, 3, 5, 0, 0, 0)); // Mon 00:00 EST
    expect(window.nextResetMs).toBe(Date.UTC(2025, 2, 10, 4, 0, 0, 0)); // Mon 00:00 EDT

    const afterDst = Date.UTC(2025, 2, 12, 12, 0, 0); // Wed Mar 12 08:00 EDT
    const afterWindow = getWeekWindow(afterDst, "America/New_York");
    expect(afterWindow.weekStartMs).toBe(Date.UTC(2025, 2, 10, 4, 0, 0, 0));
    expect(afterWindow.nextResetMs).toBe(Date.UTC(2025, 2, 17, 4, 0, 0, 0));
  });

  it("handles UTC timezone directly", () => {
    const now = Date.UTC(2025, 5, 18, 12, 0, 0); // Wed
    const window = getWeekWindow(now, "UTC");
    expect(window.weekStartMs).toBe(Date.UTC(2025, 5, 16, 0, 0, 0, 0));
    expect(window.nextResetMs).toBe(Date.UTC(2025, 5, 23, 0, 0, 0, 0));
  });

  it("rejects invalid timezones and non-finite timestamps", () => {
    expect(() => getWeekWindow(0, "Not/A_Zone")).toThrow(
      ConfigValidationError,
    );
    expect(() => getWeekWindow(Number.NaN, "Asia/Tokyo")).toThrow(
      ConfigValidationError,
    );
    expect(() =>
      getWeekWindow(Number.POSITIVE_INFINITY, "Asia/Tokyo"),
    ).toThrow(ConfigValidationError);
  });
});
