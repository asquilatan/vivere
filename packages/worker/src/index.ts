/**
 * @vivere/worker — Cloudflare Worker DoH entrypoint and QuotaDO.
 *
 * Responsibility (implemented in Milestone 2):
 * - Serve RFC 8484 DoH at `/t/<token>/dns-query` for GET and POST.
 * - Authenticate per-device 256-bit tokens with constant-time comparison and
 *   return `404` without touching storage or upstream on failure.
 * - Proxy untracked domains to upstream DoH (`1.1.1.1`) without calling
 *   `QuotaDO` and preserving upstream TTLs.
 * - Route tracked domains through the single global SQLite-backed `QuotaDO`
 *   (`idFromName("global")`), applying soft session-window accounting, lazy
 *   Monday 00:00 `Asia/Manila` reset, TTL capping, and fail-closed `NXDOMAIN`.
 *
 * Invariants:
 * - Web-standard TypeScript only: no Bun-only or Node-only runtime APIs.
 * - Never log queried domains, URLs, tokens, or remaining quota.
 *
 * Milestone 0: package skeleton only. Worker and DO logic land in Milestone 2.
 */

import { CONFIG_PACKAGE_NAME } from "@vivere/config";
import { DNS_PACKAGE_NAME } from "@vivere/dns";

/** Canonical package identifier used by workspace smoke checks. */
export const WORKER_PACKAGE_NAME = "@vivere/worker" as const;

/** Workspace dependency links verified without importing runtime logic. */
export const WORKER_WORKSPACE_LINKS = [
  CONFIG_PACKAGE_NAME,
  DNS_PACKAGE_NAME,
] as const;
