/**
 * @vivere/worker — Cloudflare Worker DoH entrypoint and `QuotaDO`.
 *
 * Responsibility:
 * - Serve RFC 8484 DoH at `/t/<token>/dns-query` for GET (`?dns=`) and POST
 *   (`application/dns-message`).
 * - Authenticate per-device 256-bit tokens with constant-time comparison and
 *   return `404` without touching storage or upstream on failure.
 * - Proxy untracked domains to upstream DoH (`config.upstreamDohUrl`) without
 *   calling `QuotaDO` and preserving upstream TTLs.
 * - Route tracked domains through the single global SQLite-backed `QuotaDO`
 *   (`idFromName("global")`), applying soft session-window accounting, lazy
 *   Monday 00:00 `Asia/Manila` reset, TTL capping, and fail-closed `NXDOMAIN`.
 *
 * Invariants:
 * - Web-standard TypeScript only: no Bun-only or Node-only runtime APIs.
 * - Never log queried domains, URLs, tokens, or remaining quota. Only static
 *   sanitized error codes are logged (`vivere:quota_do_error`,
 *   `vivere:upstream_error`).
 * - Requests with missing/invalid auth return `404` before any parsing,
 *   Durable Object call, or upstream fetch.
 * - Untracked domains never invoke `QuotaDO` and are returned byte-for-byte
 *   from upstream without TTL rewriting.
 */

import {
  CONFIG_PACKAGE_NAME,
  DEFAULT_CONFIG,
  matchBucket,
  validateConfig,
  type VivereConfig,
} from "@vivere/config";
import {
  DNS_PACKAGE_NAME,
  buildNxdomainResponse,
  decodeBase64Url,
  parseDnsQuery,
  rewritePositiveTtl,
} from "@vivere/dns";

import { authenticateDevice } from "./auth";
import { QUOTA_DO_NAME, type QuotaCheckResponse } from "./quota-do";

/** Canonical package identifier used by workspace smoke checks. */
export const WORKER_PACKAGE_NAME = "@vivere/worker" as const;

/** Workspace dependency links verified without importing runtime logic. */
export const WORKER_WORKSPACE_LINKS = [
  CONFIG_PACKAGE_NAME,
  DNS_PACKAGE_NAME,
] as const;

/** Re-export the Durable Object class as a named module-worker export. */
export { QuotaDO } from "./quota-do";

/** Default timeout (ms) waiting for `QuotaDO` before failing closed. */
export const QUOTA_DO_TIMEOUT_MS = 5_000;

/** Static error code logged when the quota Durable Object fails/times out. */
const LOG_QUOTA_DO_ERROR = "vivere:quota_do_error" as const;

/** Static error code logged when the upstream DoH resolver fails. */
const LOG_UPSTREAM_ERROR = "vivere:upstream_error" as const;

/** Minimal structural DO stub interface used by the Worker. */
export interface QuotaStubLike {
  fetch(request: Request): Promise<Response>;
}

/** Minimal structural DO namespace binding (`env.QUOTA_DO`). */
export interface QuotaNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): QuotaStubLike;
}

/** Worker bindings/secrets used by the DoH handler. */
export interface WorkerEnv {
  /**
   * Worker secret: JSON object mapping `deviceId` -> 256-bit token string,
   * e.g. `{"laptop":"...","pc":"...","phone1":"...","phone2":"..."}`.
   */
  readonly DEVICE_TOKENS?: string;
  /** SQLite-backed Durable Object binding for quota storage. */
  readonly QUOTA_DO?: QuotaNamespaceLike;
}

/** Minimal logger interface; only static sanitized codes are ever passed. */
export interface WorkerLogger {
  error(message: string): void;
}

/** Injectable quota client abstraction for tests/integration wiring. */
export interface QuotaClient {
  checkQuota(
    bucketId: string,
    deviceId: string,
    nowMs: number,
  ): Promise<QuotaCheckResponse>;
}

/** Upstream DoH fetch signature matching the platform `fetch`. */
export type UpstreamFetch = (url: string, init: RequestInit) => Promise<Response>;

/** Injectable dependencies for {@link createWorkerHandler}. */
export interface WorkerHandlerDependencies {
  /** Config-as-code override (defaults to {@link DEFAULT_CONFIG}). */
  readonly config?: VivereConfig;
  /** Clock override returning epoch milliseconds (defaults to `Date.now`). */
  readonly now?: () => number;
  /** Upstream fetch override (defaults to global `fetch`). */
  readonly fetchUpstream?: UpstreamFetch;
  /** Optional quota client override; otherwise calls `env.QUOTA_DO`. */
  readonly quota?: QuotaClient;
  /** Timeout (ms) for a `QuotaDO` check (defaults to 5000 ms). */
  readonly quotaTimeoutMs?: number;
  /** Logger override (defaults to `console.error`). */
  readonly logger?: WorkerLogger;
}

/** Worker fetch handler signature accepted by Wrangler module Workers. */
export type WorkerFetchHandler = (
  request: Request,
  env: WorkerEnv,
  ctx?: unknown,
) => Promise<Response>;

/**
 * Copy a `Uint8Array` into a fresh `ArrayBuffer` for Web `BodyInit` APIs.
 *
 * Works across workerd and DOM/Node typings (which disagree on whether a
 * `Uint8Array<ArrayBufferLike>` is directly assignable to `BodyInit`).
 */
function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(copy).set(bytes);
  return copy;
}

/**
 * RFC 8484 DNS response helper.
 *
 * Always returns `200 OK` with `Content-Type: application/dns-message` for
 * valid DNS wire payloads. Never adds headers containing query metadata.
 */
function dnsMessageResponse(bytes: Uint8Array): Response {
  return new Response(toArrayBuffer(bytes), {
    status: 200,
    headers: { "content-type": "application/dns-message" },
  });
}

/** Generic empty error response that carries no debug or query details. */
function errorResponse(status: number, headers?: Record<string, string>): Response {
  return new Response(null, headers === undefined ? { status } : { status, headers });
}

/**
 * Build a synthetic NXDOMAIN response defensively. Any unexpected builder
 * failure (e.g. a query shape the parser accepted but the builder rejects)
 * maps to a clean `400` instead of an unhandled Worker rejection; no parser
 * or query metadata is logged or leaked.
 */
function buildNxdomainHttpResponse(
  queryBytes: Uint8Array,
  negativeTtlSeconds: number,
): Response {
  try {
    return dnsMessageResponse(
      buildNxdomainResponse(queryBytes, negativeTtlSeconds),
    );
  } catch {
    return errorResponse(400);
  }
}

/** Race a promise against a timeout, clearing the timer on settlement. */
function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    return promise;
  }
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error("quota_do_timeout"));
    }, timeoutMs);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error: unknown) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}

/**
 * Call the single global `QuotaDO` (`idFromName("global")`) over its internal
 * `POST /check` endpoint.
 *
 * The request body is an internal JSON payload; the response is validated to
 * contain only a boolean `allowed`, and no usage/remaining quota is ever
 * accepted or returned to the client.
 */
async function callQuotaBinding(
  env: WorkerEnv,
  bucketId: string,
  deviceId: string,
  nowMs: number,
): Promise<QuotaCheckResponse> {
  const namespace = env.QUOTA_DO;
  if (namespace === undefined) {
    throw new Error("missing_quota_binding");
  }
  const id = namespace.idFromName(QUOTA_DO_NAME);
  const stub = namespace.get(id);
  const response = await stub.fetch(
    new Request("https://quota-do.internal/check", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ bucketId, deviceId, nowMs }),
    }),
  );
  if (!response.ok) {
    throw new Error("quota_do_status");
  }
  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    throw new Error("quota_do_payload");
  }
  if (
    typeof payload !== "object" ||
    payload === null ||
    typeof (payload as Record<string, unknown>).allowed !== "boolean"
  ) {
    throw new Error("quota_do_payload");
  }
  return {
    allowed: (payload as Record<string, unknown>).allowed as boolean,
  };
}

/**
 * Create a DoH Worker handler with injectable dependencies.
 *
 * This factory keeps the production `fetch` export tiny while allowing tests
 * to inject a deterministic clock, fake upstream fetch, fake QuotaDO
 * namespace/client, and logger spy without any network or runtime globals.
 */
export function createWorkerHandler(
  dependencies: WorkerHandlerDependencies = {},
): WorkerFetchHandler {
  const config = dependencies.config ?? DEFAULT_CONFIG;
  validateConfig(config);

  const now = dependencies.now ?? (() => Date.now());
  const logger: WorkerLogger =
    dependencies.logger ?? {
      error: (message: string) => {
        console.error(message);
      },
    };
  const upstreamFetch: UpstreamFetch =
    dependencies.fetchUpstream ??
    ((url: string, init: RequestInit) => globalThis.fetch(url, init));
  const quotaTimeoutMs = dependencies.quotaTimeoutMs ?? QUOTA_DO_TIMEOUT_MS;

  /** Fetch raw wire bytes from upstream; logs only a static error code. */
  async function fetchUpstreamBytes(
    queryBytes: Uint8Array,
  ): Promise<Uint8Array | null> {
    let response: Response;
    try {
      response = await upstreamFetch(config.upstreamDohUrl, {
        method: "POST",
        headers: {
          "content-type": "application/dns-message",
          accept: "application/dns-message",
        },
        body: toArrayBuffer(queryBytes),
      });
    } catch {
      logger.error(LOG_UPSTREAM_ERROR);
      return null;
    }
    if (!response.ok) {
      logger.error(LOG_UPSTREAM_ERROR);
      return null;
    }
    try {
      const bytes = new Uint8Array(await response.arrayBuffer());
      // A DNS message is at least its 12-byte header; shorter means a broken
      // upstream response rather than a valid wire payload.
      if (bytes.length < 12) {
        logger.error(LOG_UPSTREAM_ERROR);
        return null;
      }
      return bytes;
    } catch {
      logger.error(LOG_UPSTREAM_ERROR);
      return null;
    }
  }

  async function checkQuota(
    env: WorkerEnv,
    bucketId: string,
    deviceId: string,
    nowMs: number,
  ): Promise<QuotaCheckResponse> {
    const client = dependencies.quota;
    const result =
      client === undefined
        ? callQuotaBinding(env, bucketId, deviceId, nowMs)
        : client.checkQuota(bucketId, deviceId, nowMs);
    const checked = await withTimeout(result, quotaTimeoutMs);
    if (typeof checked?.allowed !== "boolean") {
      throw new Error("quota_do_payload");
    }
    return { allowed: checked.allowed };
  }

  return async function handleFetch(
    request: Request,
    env: WorkerEnv,
    _ctx?: unknown,
  ): Promise<Response> {
    let url: URL;
    try {
      url = new URL(request.url);
    } catch {
      return errorResponse(400);
    }

    // FR-3: authenticate the path token before any method/body handling,
    // storage access, or upstream DNS call. Failure is a bare 404.
    const deviceId = authenticateDevice(url.pathname, env.DEVICE_TOKENS);
    if (deviceId === null) {
      return errorResponse(404);
    }

    // RFC 8484 supports GET and POST only.
    if (request.method !== "GET" && request.method !== "POST") {
      return errorResponse(405, { allow: "GET, POST" });
    }

    let queryBytes: Uint8Array;
    if (request.method === "GET") {
      const dnsParam = url.searchParams.get("dns");
      if (dnsParam === null) {
        return errorResponse(400);
      }
      try {
        queryBytes = decodeBase64Url(dnsParam);
      } catch {
        return errorResponse(400);
      }
    } else {
      const contentType = request.headers.get("content-type") ?? "";
      const mediaType = contentType.split(";")[0]?.trim().toLowerCase() ?? "";
      if (mediaType !== "application/dns-message") {
        return errorResponse(415, { accept: "application/dns-message" });
      }
      try {
        queryBytes = new Uint8Array(await request.arrayBuffer());
      } catch {
        return errorResponse(400);
      }
    }

    let qname: string;
    try {
      qname = parseDnsQuery(queryBytes).qname;
    } catch {
      return errorResponse(400);
    }

    const bucket = matchBucket(qname, config);

    // FR-5 / FR-2: untracked domains (including Chrome's validation probe
    // hostnames) go straight to upstream. QuotaDO is never called and the
    // upstream response bytes (including TTLs) are returned untouched.
    if (bucket === null) {
      const upstreamBytes = await fetchUpstreamBytes(queryBytes);
      if (upstreamBytes === null) {
        return errorResponse(502);
      }
      return dnsMessageResponse(upstreamBytes);
    }

    // FR-6 / FR-9: tracked domains consult the single global QuotaDO. Any
    // error or timeout fails closed to NXDOMAIN with a sanitized log code.
    let quotaResult: QuotaCheckResponse;
    try {
      quotaResult = await checkQuota(env, bucket.id, deviceId, now());
    } catch {
      logger.error(LOG_QUOTA_DO_ERROR);
      return buildNxdomainHttpResponse(
        queryBytes,
        config.blockedNegativeTtlSeconds,
      );
    }

    if (!quotaResult.allowed) {
      // FR-7: quota exhausted -> NXDOMAIN + synthetic short-TTL SOA.
      return buildNxdomainHttpResponse(
        queryBytes,
        config.blockedNegativeTtlSeconds,
      );
    }

    // Allowed tracked query: proxy upstream and cap positive TTLs so active
    // sessions refresh periodically and blocking takes effect promptly.
    const upstreamBytes = await fetchUpstreamBytes(queryBytes);
    if (upstreamBytes === null) {
      return errorResponse(502);
    }
    let rewritten: Uint8Array;
    try {
      rewritten = rewritePositiveTtl(
        upstreamBytes,
        config.trackedPositiveTtlSeconds,
      );
    } catch {
      logger.error(LOG_UPSTREAM_ERROR);
      return errorResponse(502);
    }
    return dnsMessageResponse(rewritten);
  };
}

/** Default Worker fetch handler (wired to `DEFAULT_CONFIG`). */
export const fetch: WorkerFetchHandler = createWorkerHandler();

/** Default module-worker export consumed by Wrangler/workerd. */
export default { fetch };
