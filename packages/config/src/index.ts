/**
 * @vivere/config — config-as-code for Vivere.
 *
 * Responsibility (implemented in Milestone 1):
 * - Typed schema for quota buckets, tracked domains (exact and wildcard suffix
 *   matching), weekly quota limits, timezone (`Asia/Manila`), and soft
 *   session-window tuning (`gapSeconds` / `tailSeconds`).
 * - Pure, runtime-agnostic helpers for domain matching and Monday 00:00
 *   timezone reset calculation.
 *
 * Invariants:
 * - This package is pure TypeScript with no runtime-specific APIs (no Node,
 *   Bun, or Cloudflare imports) so it can be shared by the Worker and tests.
 * - No query logging or side effects belong here; configuration is static.
 *
 * Milestone 0: package skeleton only. Domain logic lands in Milestone 1.
 */

/** Canonical package identifier used by workspace smoke checks. */
export const CONFIG_PACKAGE_NAME = "@vivere/config" as const;
