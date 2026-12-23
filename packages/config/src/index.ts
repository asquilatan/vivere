/**
 * @vivere/config — config-as-code for Vivere.
 *
 * Responsibility:
 * - Typed schema for quota buckets, tracked domains (exact apex + subdomain
 *   suffix matching), weekly quota limits, timezone (`UTC`), and soft
 *   session-window tuning (`gapSeconds` / `tailSeconds`).
 * - Pure, runtime-agnostic helpers for domain matching and Monday 00:00
 *   timezone reset calculation.
 *
 * Invariants:
 * - This package is pure TypeScript with no runtime-specific APIs (no Node,
 *   Bun, or Cloudflare imports) so it can be shared by the Worker and tests.
 * - No query logging or side effects belong here; configuration is static.
 * - Timezone math uses Web-standard `Intl.DateTimeFormat` so it behaves the
 *   same in workerd, Node, and Bun.
 */

/** Canonical package identifier used by workspace smoke checks. */
export const CONFIG_PACKAGE_NAME = "@vivere/config" as const;

/**
 * Soft session-window tuning for a bucket.
 *
 * Quota is accounted in soft windows: a new/expired session adds `tailSeconds`
 * immediately, while activity inside `gapSeconds` of `lastSeen` adds
 * `min(now - lastSeen, gapSeconds)`. Keeping both values positive and
 * `tailSeconds <= gapSeconds` prevents a single request from overshooting the
 * maximum window charge.
 */
export interface SessionWindowConfig {
  readonly gapSeconds: number;
  readonly tailSeconds: number;
}

/** A named shared weekly quota bucket covering one or more tracked domains. */
export interface QuotaBucket {
  /** Stable identifier used in logs/state; must be non-empty and unique. */
  readonly id: string;
  /** Shared weekly quota in seconds (e.g. 14_400 = 4 hours/week). */
  readonly weeklyQuotaSeconds: number;
  /** Soft session-window tuning applied when this bucket is active. */
  readonly session: SessionWindowConfig;
  /**
   * Tracked domains. Each entry matches the exact apex and any strict
   * subdomain (see {@link matchBucket}); values are normalized before matching.
   */
  readonly domains: readonly string[];
}

/** Complete static Vivere configuration (config-as-code). */
export interface VivereConfig {
  /** IANA timezone name used to compute Monday 00:00 weekly resets. */
  readonly timezone: string;
  /** Upstream DoH endpoint used for passthrough and tracked queries. */
  readonly upstreamDohUrl: string;
  /** Maximum positive DNS TTL (seconds) returned for tracked domains. */
  readonly trackedPositiveTtlSeconds: number;
  /** Negative-cache TTL (seconds) for blocked NXDOMAIN + synthetic SOA. */
  readonly blockedNegativeTtlSeconds: number;
  /** Configured quota buckets; must be non-empty. */
  readonly buckets: readonly QuotaBucket[];
}

/** Current week window boundaries in UTC epoch milliseconds. */
export interface WeekWindow {
  /** Monday 00:00:00.000 of the current week in the configured timezone. */
  readonly weekStartMs: number;
  /** Monday 00:00:00.000 of the following week (next lazy reset). */
  readonly nextResetMs: number;
}

/** Error thrown when a `VivereConfig` violates a configuration invariant. */
export class ConfigValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConfigValidationError";
  }
}

/** Maximum TTL accepted in config: signed 31-bit DNS TTL ceiling. */
const MAX_TTL_SECONDS = 2_147_483_647;

/** Default initial configuration (UTC, 4h/week shared social quota). */
export const DEFAULT_CONFIG: VivereConfig = {
  timezone: "UTC",
  upstreamDohUrl: "https://1.1.1.1/dns-query",
  trackedPositiveTtlSeconds: 60,
  blockedNegativeTtlSeconds: 45,
  buckets: [
    {
      id: "social",
      weeklyQuotaSeconds: 14_400,
      session: {
        gapSeconds: 150,
        tailSeconds: 45,
      },
      domains: [
        "x.com",
        "twitter.com",
        "twimg.com",
        "t.co",
        "twttr.com",
        "reddit.com",
        "redd.it",
        "redditmedia.com",
        "redditstatic.com",
        "redditinc.com",
        "tiktok.com",
        "tiktokv.com",
        "tiktokcdn.com",
        "tiktokcdn-us.com",
        "musical.ly",
      ],
    },
  ],
};

/**
 * Normalize a DNS domain for case-insensitive matching.
 *
 * Lowercases, trims surrounding whitespace, and strips any trailing dots
 * (including the DNS root dot and accidental repeated dots). The result has
 * no trailing dot and is suitable for exact/suffix comparisons.
 */
export function normalizeDomain(domain: string): string {
  return domain.trim().toLowerCase().replace(/\.+$/, "");
}

/** Validate an IANA timezone name using the Web-standard Intl API. */
function isValidTimeZone(timezone: string): boolean {
  if (typeof timezone !== "string" || timezone.trim() === "") {
    return false;
  }
  try {
    // Constructing the formatter is the standard runtime-agnostic probe.
    new Intl.DateTimeFormat("en-US", { timeZone: timezone }).format(0);
    return true;
  } catch {
    return false;
  }
}

/** Validate a positive integer TTL within DNS bounds. */
function assertTtl(name: string, value: number): void {
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value <= 0 ||
    value > MAX_TTL_SECONDS
  ) {
    throw new ConfigValidationError(
      `${name} must be an integer between 1 and ${MAX_TTL_SECONDS} seconds`,
    );
  }
}

/** Validate a positive integer number of seconds. */
function assertPositiveSeconds(name: string, value: number): void {
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value <= 0
  ) {
    throw new ConfigValidationError(
      `${name} must be a positive integer number of seconds`,
    );
  }
}

/** Normalized domain syntax check (non-empty, dot-separated, 1..63 per label). */
function assertValidDomain(normalized: string, raw: string): void {
  if (normalized.length === 0 || normalized.length > 253) {
    throw new ConfigValidationError(
      `Domain "${raw}" must normalize to between 1 and 253 characters`,
    );
  }
  const labels = normalized.split(".");
  for (const label of labels) {
    if (
      label.length === 0 ||
      label.length > 63 ||
      !/^[a-z0-9_-]+$/.test(label)
    ) {
      throw new ConfigValidationError(`Invalid domain: "${raw}"`);
    }
  }
}

/**
 * Validate all configuration invariants, throwing {@link ConfigValidationError}
 * on the first violation.
 *
 * Checked invariants:
 * - valid IANA `timezone`;
 * - non-empty HTTPS `upstreamDohUrl`;
 * - positive integer TTL bounds for tracked and blocked responses;
 * - at least one bucket, unique non-empty bucket IDs, positive weekly quotas;
 * - positive `gapSeconds` / `tailSeconds` with `tailSeconds <= gapSeconds`;
 * - every bucket has a non-empty domain list with syntactically valid domains;
 * - no normalized domain is tracked by more than one bucket, and domains in
 *   different buckets may not overlap (exact duplicate or ancestor/descendant
 *   suffix such as `a.example.com` vs `example.com`).
 */
export function validateConfig(config: VivereConfig): void {
  if (!config || typeof config !== "object") {
    throw new ConfigValidationError("Config must be an object");
  }

  if (typeof config.timezone !== "string" || !isValidTimeZone(config.timezone)) {
    throw new ConfigValidationError(
      `Invalid IANA timezone: "${String(config.timezone)}"`,
    );
  }

  if (
    typeof config.upstreamDohUrl !== "string" ||
    config.upstreamDohUrl.trim() === ""
  ) {
    throw new ConfigValidationError("upstreamDohUrl must be a non-empty URL");
  }
  // Validate without the DOM `URL` global so this package compiles under the
  // minimal ES2022 lib and stays runtime-agnostic.
  if (
    !/^https:\/\/[^\s/?#]+(?:\/[^\s]*)?$/i.test(config.upstreamDohUrl.trim())
  ) {
    throw new ConfigValidationError(
      `Invalid upstreamDohUrl: "${config.upstreamDohUrl}"`,
    );
  }

  assertTtl("trackedPositiveTtlSeconds", config.trackedPositiveTtlSeconds);
  assertTtl("blockedNegativeTtlSeconds", config.blockedNegativeTtlSeconds);

  if (!Array.isArray(config.buckets) || config.buckets.length === 0) {
    throw new ConfigValidationError("buckets must be a non-empty array");
  }

  const bucketIds = new Set<string>();
  const seenDomains = new Map<string, string>();

  for (const bucket of config.buckets) {
    if (!bucket || typeof bucket !== "object") {
      throw new ConfigValidationError("Each bucket must be an object");
    }
    if (typeof bucket.id !== "string" || bucket.id.trim() === "") {
      throw new ConfigValidationError("Bucket id must be a non-empty string");
    }
    if (bucketIds.has(bucket.id)) {
      throw new ConfigValidationError(`Duplicate bucket id: "${bucket.id}"`);
    }
    bucketIds.add(bucket.id);

    assertPositiveSeconds(
      `buckets[${bucket.id}].weeklyQuotaSeconds`,
      bucket.weeklyQuotaSeconds,
    );

    if (!bucket.session || typeof bucket.session !== "object") {
      throw new ConfigValidationError(
        `buckets[${bucket.id}].session must be an object`,
      );
    }
    assertPositiveSeconds(
      `buckets[${bucket.id}].session.gapSeconds`,
      bucket.session.gapSeconds,
    );
    assertPositiveSeconds(
      `buckets[${bucket.id}].session.tailSeconds`,
      bucket.session.tailSeconds,
    );
    if (bucket.session.tailSeconds > bucket.session.gapSeconds) {
      throw new ConfigValidationError(
        `buckets[${bucket.id}].session.tailSeconds must not exceed gapSeconds`,
      );
    }

    if (!Array.isArray(bucket.domains) || bucket.domains.length === 0) {
      throw new ConfigValidationError(
        `buckets[${bucket.id}].domains must be a non-empty array`,
      );
    }

    for (const rawDomain of bucket.domains) {
      if (typeof rawDomain !== "string") {
        throw new ConfigValidationError(
          `buckets[${bucket.id}].domains entries must be strings`,
        );
      }
      const normalized = normalizeDomain(rawDomain);
      assertValidDomain(normalized, rawDomain);

      for (const [existingDomain, owner] of seenDomains) {
        if (owner === bucket.id) {
          if (existingDomain === normalized) {
            throw new ConfigValidationError(
              `Domain "${normalized}" is configured more than once (buckets "${owner}" and "${bucket.id}")`,
            );
          }
          // Redundant nested entries within the same bucket are harmless.
          continue;
        }
        if (
          normalized === existingDomain ||
          normalized.endsWith(`.${existingDomain}`) ||
          existingDomain.endsWith(`.${normalized}`)
        ) {
          throw new ConfigValidationError(
            `Domain "${normalized}" overlaps with domain "${existingDomain}" across buckets "${owner}" and "${bucket.id}"`,
          );
        }
      }
      seenDomains.set(normalized, bucket.id);
    }
  }
}

/**
 * Match a queried domain against configured buckets.
 *
 * Matching is case-insensitive, ignores trailing dots, and enforces a strict
 * label boundary: `x.com` matches both `x.com` and `api.x.com`, but never
 * `notx.com` or `myx.com` (a naive `endsWith("x.com")` would be a security bug
 * here because it would track unrelated sites).
 *
 * Returns the first matching bucket, or `null` for untracked domains.
 */
export function matchBucket(
  domain: string,
  config: VivereConfig,
): QuotaBucket | null {
  const normalized = normalizeDomain(domain);
  if (normalized.length === 0) {
    return null;
  }

  for (const bucket of config.buckets) {
    for (const rawCandidate of bucket.domains) {
      const candidate = normalizeDomain(rawCandidate);
      if (candidate.length === 0) {
        continue;
      }
      if (
        normalized === candidate ||
        normalized.endsWith(`.${candidate}`)
      ) {
        return bucket;
      }
    }
  }
  return null;
}

interface LocalDateTimeParts {
  year: number;
  month: number;
  day: number;
  hour: number;
  minute: number;
  second: number;
}

/**
 * Cache formatters per timezone: `Intl.DateTimeFormat` construction is
 * comparatively expensive and `getWeekWindow` sits on the hot path for tracked
 * requests. Caching keeps the calculation well under 1 ms on Workers.
 */
const formatterCache = new Map<string, Intl.DateTimeFormat>();

function getFormatter(timezone: string): Intl.DateTimeFormat {
  let formatter = formatterCache.get(timezone);
  if (formatter === undefined) {
    try {
      formatter = new Intl.DateTimeFormat("en-US", {
        timeZone: timezone,
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hourCycle: "h23",
      });
    } catch {
      throw new ConfigValidationError(`Invalid IANA timezone: "${timezone}"`);
    }
    formatterCache.set(timezone, formatter);
  }
  return formatter;
}

/** Extract calendar/clock parts of an instant in the target timezone. */
function getLocalParts(utcMs: number, timezone: string): LocalDateTimeParts {
  const parts = getFormatter(timezone).formatToParts(new Date(utcMs));
  let year = 0;
  let month = 0;
  let day = 0;
  let hour = 0;
  let minute = 0;
  let second = 0;
  for (const part of parts) {
    switch (part.type) {
      case "year":
        year = Number(part.value);
        break;
      case "month":
        month = Number(part.value);
        break;
      case "day":
        day = Number(part.value);
        break;
      case "hour":
        hour = Number(part.value);
        break;
      case "minute":
        minute = Number(part.value);
        break;
      case "second":
        second = Number(part.value);
        break;
      default:
        break;
    }
  }
  return { year, month, day, hour, minute, second };
}

/**
 * Offset (in ms) of the target timezone relative to UTC at `utcMs`:
 * `local wall-clock interpreted as UTC - actual UTC instant`.
 */
function getTimeZoneOffsetMs(utcMs: number, timezone: string): number {
  const parts = getLocalParts(utcMs, timezone);
  const localAsUtc = Date.UTC(
    parts.year,
    parts.month - 1,
    parts.day,
    parts.hour,
    parts.minute,
    parts.second,
  );
  // The formatter has second resolution; truncate the instant to match.
  const truncatedUtcMs = Math.floor(utcMs / 1000) * 1000;
  return localAsUtc - truncatedUtcMs;
}

/**
 * Convert a local calendar date at midnight in `timezone` to UTC epoch ms.
 *
 * Iterates the offset calculation to handle DST/timezone offset changes at
 * or near the target date (the offset at the initial UTC guess may differ from
 * the offset at the resolved instant).
 */
function zonedMidnightToUtcMs(
  year: number,
  month: number,
  day: number,
  timezone: string,
): number {
  const targetLocalAsUtc = Date.UTC(year, month - 1, day, 0, 0, 0, 0);
  let guess = targetLocalAsUtc;
  for (let i = 0; i < 4; i += 1) {
    const offset = getTimeZoneOffsetMs(guess, timezone);
    const candidate = targetLocalAsUtc - offset;
    if (candidate === guess) {
      return guess;
    }
    guess = candidate;
  }
  // DST gaps at exact midnight are rare; the converged best effort is returned.
  return guess;
}

/**
 * Compute the current weekly window in `timezone`.
 *
 * Weeks start Monday 00:00:00.000 local time and end the following Monday
 * 00:00:00.000. Boundary behavior:
 * - exactly Monday 00:00:00.000 belongs to the NEW week (`weekStartMs === now`);
 * - Sunday 23:59:59.999 belongs to the ending week (`nextResetMs > now`).
 *
 * The local weekday is derived from the local calendar date, then the Monday
 * date is converted back to UTC via offset iteration so DST transitions are
 * handled correctly without any third-party timezone library.
 */
export function getWeekWindow(nowMs: number, timezone: string): WeekWindow {
  if (!Number.isFinite(nowMs)) {
    throw new ConfigValidationError("nowMs must be a finite number");
  }

  const local = getLocalParts(nowMs, timezone);

  // Weekday of the local calendar date (0 = Sunday, 1 = Monday, ...).
  const localDayUtcMs = Date.UTC(local.year, local.month - 1, local.day);
  const dayOfWeek = new Date(localDayUtcMs).getUTCDay();
  const daysSinceMonday = (dayOfWeek + 6) % 7;

  // Normalize the Monday local date through Date.UTC to handle month/year
  // rollover (e.g. Jan 1 mid-week or a week spanning a year boundary).
  const mondayDate = new Date(
    Date.UTC(local.year, local.month - 1, local.day - daysSinceMonday),
  );
  const mondayYear = mondayDate.getUTCFullYear();
  const mondayMonth = mondayDate.getUTCMonth() + 1;
  const mondayDay = mondayDate.getUTCDate();

  const nextMondayDate = new Date(
    Date.UTC(mondayYear, mondayMonth - 1, mondayDay + 7),
  );

  const weekStartMs = zonedMidnightToUtcMs(
    mondayYear,
    mondayMonth,
    mondayDay,
    timezone,
  );
  const nextResetMs = zonedMidnightToUtcMs(
    nextMondayDate.getUTCFullYear(),
    nextMondayDate.getUTCMonth() + 1,
    nextMondayDate.getUTCDate(),
    timezone,
  );

  return { weekStartMs, nextResetMs };
}
