import { describe, expect, it, vi } from "vitest";

import { DEFAULT_CONFIG, type QuotaBucket, type VivereConfig } from "@vivere/config";
import { buildNxdomainResponse, encodeBase64Url } from "@vivere/dns";

import {
  authenticateDevice,
  constantTimeEqual,
  constantTimeEqualBytes,
  parseDeviceTokens,
  parseDohPath,
} from "../packages/worker/src/auth";
import { QuotaDO } from "../packages/worker/src/quota-do";
import {
  createWorkerHandler,
  type QuotaClient,
  type QuotaNamespaceLike,
  type UpstreamFetch,
  type WorkerEnv,
  type WorkerLogger,
} from "../packages/worker/src/index";
import {
  buildAResponse,
  buildQuery,
  inspectDnsResponse,
  manilaMs,
  toArrayBuffer,
} from "./helpers/dns";
import { NodeSqliteStorage } from "./helpers/sqlite";

const SOCIAL = DEFAULT_CONFIG.buckets[0]!;
const T0 = manilaMs(2026, 1, 5, 12, 0, 0);

const TOKEN_LAPTOP = "a".repeat(64);
const TOKEN_PC = "b".repeat(64);
const TOKEN_PHONE1 = "c".repeat(64);
const TOKEN_PHONE2 = "d".repeat(64);

const DEVICE_TOKEN_ENTRIES: ReadonlyArray<readonly [string, string]> = [
  ["laptop", TOKEN_LAPTOP],
  ["pc", TOKEN_PC],
  ["phone1", TOKEN_PHONE1],
  ["phone2", TOKEN_PHONE2],
];
const DEVICE_TOKENS = JSON.stringify(Object.fromEntries(DEVICE_TOKEN_ENTRIES));

function dohUrl(token: string): string {
  return `https://vivere.test/t/${token}/dns-query`;
}

function getRequest(token: string, query: Uint8Array): Request {
  return new Request(`${dohUrl(token)}?dns=${encodeBase64Url(query)}`);
}

function postRequest(
  token: string,
  query: Uint8Array,
  contentType = "application/dns-message",
): Request {
  return new Request(dohUrl(token), {
    method: "POST",
    headers: { "content-type": contentType },
    body: toArrayBuffer(query),
  });
}

function withQuotaSeconds(weeklyQuotaSeconds: number): VivereConfig {
  const bucket: QuotaBucket = { ...SOCIAL, weeklyQuotaSeconds };
  return { ...DEFAULT_CONFIG, buckets: [bucket] };
}

interface UpstreamCall {
  readonly url: string;
  readonly init: RequestInit;
  readonly body: Uint8Array;
}

interface UpstreamRecorder {
  readonly fetchUpstream: UpstreamFetch;
  readonly calls: UpstreamCall[];
}

function createUpstreamRecorder(
  responseTtlSeconds = 300,
): UpstreamRecorder {
  const calls: UpstreamCall[] = [];
  const fetchUpstream: UpstreamFetch = async (url, init) => {
    const bodyBytes =
      init.body instanceof Uint8Array
        ? init.body
        : init.body instanceof ArrayBuffer
          ? new Uint8Array(init.body)
          : null;
    if (bodyBytes === null) {
      throw new Error("expected binary request body");
    }
    calls.push({ url, init, body: bodyBytes });
    const responseBytes = buildAResponse(bodyBytes, responseTtlSeconds);
    return new Response(toArrayBuffer(responseBytes), {
      status: 200,
      headers: { "content-type": "application/dns-message" },
    });
  };
  return { fetchUpstream, calls };
}

interface DoNamespaceSpy {
  readonly namespace: QuotaNamespaceLike;
  readonly names: string[];
  fetchCalls(): number;
}

function createDoNamespace(quota: QuotaDO): DoNamespaceSpy {
  const names: string[] = [];
  let fetchCalls = 0;
  const namespace: QuotaNamespaceLike = {
    idFromName(name: string): unknown {
      names.push(name);
      return name;
    },
    get(_id: unknown) {
      return {
        async fetch(request: Request): Promise<Response> {
          fetchCalls += 1;
          return quota.fetch(request);
        },
      };
    },
  };
  return { namespace, names, fetchCalls: () => fetchCalls };
}

function createThrowingNamespace(): {
  readonly namespace: QuotaNamespaceLike;
  calls(): number;
} {
  let calls = 0;
  const namespace: QuotaNamespaceLike = {
    idFromName(): unknown {
      calls += 1;
      throw new Error("unexpected_quota_call");
    },
    get(_id: unknown) {
      calls += 1;
      throw new Error("unexpected_quota_call");
    },
  };
  return { namespace, calls: () => calls };
}

function createLogger(): { logger: WorkerLogger; errors: string[] } {
  const errors: string[] = [];
  const logger: WorkerLogger = {
    error(message: string) {
      errors.push(message);
    },
  };
  return { logger, errors };
}

describe("per-device constant-time auth", () => {
  it("parses exact /t/<token>/dns-query paths only", () => {
    expect(parseDohPath("/t/abc/dns-query")).toBe("abc");
    expect(parseDohPath("/t/abc/dns-query/")).toBeNull();
    expect(parseDohPath("/t//dns-query")).toBeNull();
    expect(parseDohPath("/t/abc/dns")).toBeNull();
    expect(parseDohPath("/t/abc/dns-query/extra")).toBeNull();
    expect(parseDohPath("/dns-query")).toBeNull();
    expect(parseDohPath("t/abc/dns-query")).toBeNull();
  });

  it("parses DEVICE_TOKENS JSON and authenticates each configured device", () => {
    const entries = parseDeviceTokens(DEVICE_TOKENS);
    expect(entries).toHaveLength(4);
    for (const [deviceId, token] of DEVICE_TOKEN_ENTRIES) {
      expect(authenticateDevice(dohUrl(token).replace("https://vivere.test", ""), DEVICE_TOKENS)).toBe(
        deviceId,
      );
    }

    expect(parseDeviceTokens(undefined)).toEqual([]);
    expect(parseDeviceTokens("")).toEqual([]);
    expect(parseDeviceTokens("{invalid")).toEqual([]);
    expect(parseDeviceTokens("[1,2,3]")).toEqual([]);
    expect(parseDeviceTokens(JSON.stringify({ laptop: "", " ": "abc" }))).toEqual([]);

    expect(
      authenticateDevice(`/t/${"a".repeat(63)}/dns-query`, DEVICE_TOKENS),
    ).toBeNull();
    expect(
      authenticateDevice(`/t/${"a".repeat(63)}b/dns-query`, DEVICE_TOKENS),
    ).toBeNull();
    expect(
      authenticateDevice(`/t/${TOKEN_LAPTOP}x/dns-query`, DEVICE_TOKENS),
    ).toBeNull();
    expect(authenticateDevice(`/t/wrong/dns-query`, DEVICE_TOKENS)).toBeNull();
    expect(authenticateDevice(`/t/${TOKEN_LAPTOP}/dns-query`, undefined)).toBeNull();
  });

  it("constant-time comparison handles equal, prefix, and length mismatches", () => {
    expect(constantTimeEqual(TOKEN_LAPTOP, TOKEN_LAPTOP)).toBe(true);
    expect(constantTimeEqual("abc", "abc")).toBe(true);
    expect(constantTimeEqual("abc", "abd")).toBe(false);
    expect(constantTimeEqual("abc", "abcd")).toBe(false);
    expect(constantTimeEqual("abcd", "abc")).toBe(false);
    expect(constantTimeEqual("abc", "")).toBe(false);
    expect(constantTimeEqual("", " ")).toBe(false);

    expect(
      constantTimeEqualBytes(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3])),
    ).toBe(true);
    expect(
      constantTimeEqualBytes(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2])),
    ).toBe(false);
    expect(
      constantTimeEqualBytes(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4])),
    ).toBe(false);
  });

  it("returns 404 for invalid/missing tokens and wrong paths without DO or upstream calls", async () => {
    const namespace = createThrowingNamespace();
    const upstream = createUpstreamRecorder();
    const { logger, errors } = createLogger();
    const handler = createWorkerHandler({
      fetchUpstream: upstream.fetchUpstream,
      logger,
      now: () => T0,
    });
    const env: WorkerEnv = {
      DEVICE_TOKENS,
      QUOTA_DO: namespace.namespace,
    };
    const query = buildQuery("example.com");
    const encoded = encodeBase64Url(query);

    const requests: Request[] = [
      new Request(`https://vivere.test/t/wrong/dns-query?dns=${encoded}`),
      new Request(`https://vivere.test/t/${TOKEN_LAPTOP.slice(0, 32)}/dns-query?dns=${encoded}`),
      new Request(`https://vivere.test/dns-query?dns=${encoded}`),
      new Request(`https://vivere.test/t//dns-query?dns=${encoded}`),
      new Request(`https://vivere.test/t/${TOKEN_LAPTOP}/other?dns=${encoded}`),
      new Request(`https://vivere.test/t/${TOKEN_LAPTOP}/dns-query/extra?dns=${encoded}`),
      new Request(`https://vivere.test/t/${TOKEN_LAPTOP}x/dns-query?dns=${encoded}`),
    ];
    for (const request of requests) {
      const response = await handler(request, env);
      expect(response.status).toBe(404);
      expect(await response.text()).toBe("");
    }

    // Missing DEVICE_TOKENS secret fails closed with 404.
    const noSecret = await handler(
      new Request(`https://vivere.test/t/${TOKEN_LAPTOP}/dns-query?dns=${encoded}`),
      {},
    );
    expect(noSecret.status).toBe(404);

    expect(namespace.calls()).toBe(0);
    expect(upstream.calls).toHaveLength(0);
    expect(errors).toEqual([]);
  });
});

describe("RFC 8484 DoH handler", () => {
  it("serves GET ?dns=<base64url> for tracked domains with TTL cap", async () => {
    const sql = new NodeSqliteStorage();
    const quota = new QuotaDO({ storage: { sql } }, {}, DEFAULT_CONFIG);
    const namespace = createDoNamespace(quota);
    const upstream = createUpstreamRecorder(300);
    const { logger, errors } = createLogger();
    const handler = createWorkerHandler({
      fetchUpstream: upstream.fetchUpstream,
      logger,
      now: () => T0,
    });
    const env: WorkerEnv = {
      DEVICE_TOKENS,
      QUOTA_DO: namespace.namespace,
    };

    const query = buildQuery("api.x.com", { id: 0x1111 });
    const response = await handler(getRequest(TOKEN_LAPTOP, query), env);

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/dns-message");
    const bytes = new Uint8Array(await response.arrayBuffer());
    const inspected = inspectDnsResponse(bytes);
    expect(inspected.id).toBe(0x1111);
    expect(inspected.rcode).toBe(0);
    expect(inspected.answers[0]?.ttl).toBe(
      DEFAULT_CONFIG.trackedPositiveTtlSeconds,
    );

    expect(namespace.names).toEqual(["global"]);
    expect(namespace.fetchCalls()).toBe(1);
    expect(upstream.calls).toHaveLength(1);
    const call = upstream.calls[0]!;
    expect(call.url).toBe(DEFAULT_CONFIG.upstreamDohUrl);
    expect(call.init.method).toBe("POST");
    const forwardedHeaders = new Headers(call.init.headers);
    expect(forwardedHeaders.get("content-type")).toBe("application/dns-message");
    expect(forwardedHeaders.get("accept")).toBe("application/dns-message");
    expect(Array.from(call.body)).toEqual(Array.from(query));

    expect(sql.getBucketState("social")?.usedMs).toBe(45_000);
    expect(sql.getBucketState("social")?.sessions.laptop?.lastSeenMs).toBe(T0);
    expect(errors).toEqual([]);
  });

  it("serves POST application/dns-message for tracked domains and binds deviceId", async () => {
    const sql = new NodeSqliteStorage();
    const quota = new QuotaDO({ storage: { sql } }, {}, DEFAULT_CONFIG);
    const namespace = createDoNamespace(quota);
    const upstream = createUpstreamRecorder(300);
    const { logger, errors } = createLogger();
    const handler = createWorkerHandler({
      fetchUpstream: upstream.fetchUpstream,
      logger,
      now: () => T0,
    });
    const env: WorkerEnv = {
      DEVICE_TOKENS,
      QUOTA_DO: namespace.namespace,
    };

    const query = buildQuery("reddit.com", { id: 0x2222 });
    const response = await handler(postRequest(TOKEN_PC, query), env);

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/dns-message");
    const inspected = inspectDnsResponse(
      new Uint8Array(await response.arrayBuffer()),
    );
    expect(inspected.id).toBe(0x2222);
    expect(inspected.answers[0]?.ttl).toBe(60);
    expect(upstream.calls).toHaveLength(1);
    expect(Array.from(upstream.calls[0]!.body)).toEqual(Array.from(query));
    expect(sql.getBucketState("social")?.sessions.pc?.lastSeenMs).toBe(T0);
    expect(errors).toEqual([]);
  });

  it("rejects malformed DNS packets with 400, wrong media type with 415, and unsupported methods with 405", async () => {
    const namespace = createThrowingNamespace();
    const upstream = createUpstreamRecorder();
    const { logger, errors } = createLogger();
    const handler = createWorkerHandler({
      fetchUpstream: upstream.fetchUpstream,
      logger,
      now: () => T0,
    });
    const env: WorkerEnv = {
      DEVICE_TOKENS,
      QUOTA_DO: namespace.namespace,
    };

    const validQuery = buildQuery("example.com");

    // GET missing ?dns= parameter.
    const missingDns = await handler(
      new Request(dohUrl(TOKEN_LAPTOP)),
      env,
    );
    expect(missingDns.status).toBe(400);

    // GET invalid base64url characters.
    const badBase64 = await handler(
      new Request(`${dohUrl(TOKEN_LAPTOP)}?dns=%%%`),
      env,
    );
    expect(badBase64.status).toBe(400);

    // GET valid base64url decoding to a truncated DNS packet.
    const shortPacket = await handler(
      new Request(
        `${dohUrl(TOKEN_LAPTOP)}?dns=${encodeBase64Url(new Uint8Array([1, 2, 3]))}`,
      ),
      env,
    );
    expect(shortPacket.status).toBe(400);

    // POST with malformed DNS wire bytes.
    const malformedPost = await handler(
      postRequest(
        TOKEN_LAPTOP,
        new TextEncoder().encode("not a dns packet"),
      ),
      env,
    );
    expect(malformedPost.status).toBe(400);

    // POST with wrong Content-Type.
    const wrongType = await handler(
      postRequest(TOKEN_LAPTOP, validQuery, "application/json"),
      env,
    );
    expect(wrongType.status).toBe(415);

    // Unsupported HTTP methods.
    for (const method of ["PUT", "DELETE", "PATCH"]) {
      const response = await handler(
        new Request(dohUrl(TOKEN_LAPTOP), { method }),
        env,
      );
      expect(response.status).toBe(405);
      expect(response.headers.get("allow")).toBe("GET, POST");
    }

    expect(namespace.calls()).toBe(0);
    expect(upstream.calls).toHaveLength(0);
    expect(errors).toEqual([]);
  });
});

describe("untracked passthrough (including Chrome probes)", () => {
  it("proxies untracked domains directly with zero DO calls and untouched TTLs", async () => {
    for (const domain of ["example.com", "chrome-probe.invalid"]) {
      const namespace = createThrowingNamespace();
      const upstream = createUpstreamRecorder(300);
      const { logger, errors } = createLogger();
      const handler = createWorkerHandler({
        fetchUpstream: upstream.fetchUpstream,
        logger,
        now: () => T0,
      });
      const env: WorkerEnv = {
        DEVICE_TOKENS,
        QUOTA_DO: namespace.namespace,
      };
      const query = buildQuery(domain, { id: 0x3333 });
      const response =
        domain === "example.com"
          ? await handler(getRequest(TOKEN_LAPTOP, query), env)
          : await handler(postRequest(TOKEN_PHONE1, query), env);

      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")).toBe("application/dns-message");
      const bytes = new Uint8Array(await response.arrayBuffer());
      expect(Array.from(bytes)).toEqual(
        Array.from(buildAResponse(query, 300)),
      );
      expect(inspectDnsResponse(bytes).answers[0]?.ttl).toBe(300);

      expect(namespace.calls()).toBe(0);
      expect(upstream.calls).toHaveLength(1);
      expect(upstream.calls[0]!.url).toBe(DEFAULT_CONFIG.upstreamDohUrl);
      expect(Array.from(upstream.calls[0]!.body)).toEqual(Array.from(query));
      const forwardedHeaders = new Headers(upstream.calls[0]!.init.headers);
      expect(forwardedHeaders.get("content-type")).toBe("application/dns-message");
      expect(errors).toEqual([]);
    }
  });
});

describe("shared quota exhaustion and reset through Worker + QuotaDO", () => {
  it("blocks with NXDOMAIN + synthetic 45s SOA once shared quota is exhausted", async () => {
    const config = withQuotaSeconds(100);
    const sql = new NodeSqliteStorage();
    const quota = new QuotaDO({ storage: { sql } }, {}, config);
    const namespace = createDoNamespace(quota);
    const upstream = createUpstreamRecorder(300);
    const { logger, errors } = createLogger();
    const handler = createWorkerHandler({
      config,
      fetchUpstream: upstream.fetchUpstream,
      logger,
      now: () => T0,
    });
    const env: WorkerEnv = {
      DEVICE_TOKENS,
      QUOTA_DO: namespace.namespace,
    };
    const query = buildQuery("reddit.com", { id: 0x4444 });

    // laptop: 45s used (allowed)
    const first = await handler(getRequest(TOKEN_LAPTOP, query), env);
    expect(first.status).toBe(200);
    expect(
      inspectDnsResponse(new Uint8Array(await first.arrayBuffer()))
        .answers[0]?.ttl,
    ).toBe(60);

    // phone1: +45s = 90s (still allowed)
    const second = await handler(getRequest(TOKEN_PHONE1, query), env);
    expect(second.status).toBe(200);
    expect(
      inspectDnsResponse(new Uint8Array(await second.arrayBuffer()))
        .answers[0]?.ttl,
    ).toBe(60);

    // pc: +45s = 135s >= 100s -> blocked with NXDOMAIN + short SOA.
    const blocked = await handler(getRequest(TOKEN_PC, query), env);
    expect(blocked.status).toBe(200);
    expect(blocked.headers.get("content-type")).toBe("application/dns-message");
    const blockedBytes = new Uint8Array(await blocked.arrayBuffer());
    expect(Array.from(blockedBytes)).toEqual(
      Array.from(
        buildNxdomainResponse(query, config.blockedNegativeTtlSeconds),
      ),
    );
    const inspected = inspectDnsResponse(blockedBytes);
    expect(inspected.rcode).toBe(3);
    expect(inspected.ancount).toBe(0);
    expect(inspected.nscount).toBe(1);
    const soa = inspected.authorities[0]!;
    expect(soa.type).toBe(6);
    expect(soa.ttl).toBe(45);
    expect(soa.minimum).toBe(45);

    // Blocked query must not reach upstream; exhaustion flushes immediately.
    expect(upstream.calls).toHaveLength(2);
    expect(sql.getBucketState("social")?.usedMs).toBe(135_000);
    expect(errors).toEqual([]);

    // Subsequent device query stays blocked without upstream traffic.
    const stillBlocked = await handler(getRequest(TOKEN_PHONE2, query), env);
    expect(stillBlocked.status).toBe(200);
    expect(
      inspectDnsResponse(new Uint8Array(await stillBlocked.arrayBuffer())).rcode,
    ).toBe(3);
    expect(upstream.calls).toHaveLength(2);
  });

  it("unblocks and clears usedMs/sessions on lazy Monday 00:00 Asia/Manila reset", async () => {
    const config = withQuotaSeconds(60);
    const sql = new NodeSqliteStorage();
    const quota = new QuotaDO({ storage: { sql } }, {}, config);
    const namespace = createDoNamespace(quota);
    const upstream = createUpstreamRecorder(300);
    const { logger, errors } = createLogger();
    let nowMs = manilaMs(2026, 1, 11, 23, 59, 55); // Sunday 23:59:55 Manila
    const handler = createWorkerHandler({
      config,
      fetchUpstream: upstream.fetchUpstream,
      logger,
      now: () => nowMs,
    });
    const env: WorkerEnv = {
      DEVICE_TOKENS,
      QUOTA_DO: namespace.namespace,
    };
    const query = buildQuery("x.com", { id: 0x5555 });

    // laptop: 45s used (allowed).
    const first = await handler(getRequest(TOKEN_LAPTOP, query), env);
    expect(first.status).toBe(200);
    expect(
      inspectDnsResponse(new Uint8Array(await first.arrayBuffer())).rcode,
    ).toBe(0);
    expect(upstream.calls).toHaveLength(1);

    // phone1: +45s = 90s >= 60s -> exhausted/blocked.
    nowMs = manilaMs(2026, 1, 11, 23, 59, 56);
    const blocked = await handler(getRequest(TOKEN_PHONE1, query), env);
    expect(
      inspectDnsResponse(new Uint8Array(await blocked.arrayBuffer())).rcode,
    ).toBe(3);
    expect(upstream.calls).toHaveLength(1);

    // Monday 00:00:05 Manila (only 9s after last persist): lazy reset unblocks.
    nowMs = manilaMs(2026, 1, 12, 0, 0, 5);
    const unblocked = await handler(getRequest(TOKEN_LAPTOP, query), env);
    expect(unblocked.status).toBe(200);
    const bytes = new Uint8Array(await unblocked.arrayBuffer());
    const inspected = inspectDnsResponse(bytes);
    expect(inspected.rcode).toBe(0);
    expect(inspected.answers[0]?.ttl).toBe(60);
    expect(upstream.calls).toHaveLength(2);

    const persisted = sql.getBucketState("social");
    expect(persisted?.weekStartMs).toBe(manilaMs(2026, 1, 12, 0, 0, 0));
    expect(persisted?.nextResetMs).toBe(manilaMs(2026, 1, 19, 0, 0, 0));
    expect(persisted?.usedMs).toBe(45_000);
    expect(Object.keys(persisted?.sessions ?? {})).toEqual(["laptop"]);
    expect(persisted?.sessions.laptop?.lastSeenMs).toBe(nowMs);
    expect(errors).toEqual([]);
  });
});

describe("fail-closed behavior and upstream errors", () => {
  it("returns NXDOMAIN when QuotaDO throws while untracked domains still resolve", async () => {
    const namespace = createThrowingNamespace();
    const upstream = createUpstreamRecorder(300);
    const { logger, errors } = createLogger();
    const handler = createWorkerHandler({
      fetchUpstream: upstream.fetchUpstream,
      logger,
      now: () => T0,
    });
    const env: WorkerEnv = {
      DEVICE_TOKENS,
      QUOTA_DO: namespace.namespace,
    };

    const trackedQuery = buildQuery("x.com", { id: 0x6666 });
    const blocked = await handler(
      getRequest(TOKEN_LAPTOP, trackedQuery),
      env,
    );
    expect(blocked.status).toBe(200);
    expect(blocked.headers.get("content-type")).toBe("application/dns-message");
    const blockedBytes = new Uint8Array(await blocked.arrayBuffer());
    expect(Array.from(blockedBytes)).toEqual(
      Array.from(
        buildNxdomainResponse(
          trackedQuery,
          DEFAULT_CONFIG.blockedNegativeTtlSeconds,
        ),
      ),
    );
    const inspected = inspectDnsResponse(blockedBytes);
    expect(inspected.rcode).toBe(3);
    expect(inspected.authorities[0]?.ttl).toBe(45);
    expect(inspected.authorities[0]?.minimum).toBe(45);
    expect(upstream.calls).toHaveLength(0);
    expect(errors).toEqual(["vivere:quota_do_error"]);
    expect(namespace.calls()).toBe(1);

    const untrackedQuery = buildQuery("example.com", { id: 0x6667 });
    const passed = await handler(
      getRequest(TOKEN_LAPTOP, untrackedQuery),
      env,
    );
    expect(passed.status).toBe(200);
    expect(
      Array.from(new Uint8Array(await passed.arrayBuffer())),
    ).toEqual(Array.from(buildAResponse(untrackedQuery, 300)));
    expect(upstream.calls).toHaveLength(1);
    expect(errors).toEqual(["vivere:quota_do_error"]);
  });

  it("returns NXDOMAIN when QuotaDO times out", async () => {
    const upstream = createUpstreamRecorder(300);
    const { logger, errors } = createLogger();
    const hangingQuota: QuotaClient = {
      checkQuota: () => new Promise<never>(() => {}),
    };
    const handler = createWorkerHandler({
      quota: hangingQuota,
      quotaTimeoutMs: 10,
      fetchUpstream: upstream.fetchUpstream,
      logger,
      now: () => T0,
    });
    const query = buildQuery("reddit.com", { id: 0x7777 });
    const response = await handler(getRequest(TOKEN_LAPTOP, query), {
      DEVICE_TOKENS,
    });

    expect(response.status).toBe(200);
    expect(
      Array.from(new Uint8Array(await response.arrayBuffer())),
    ).toEqual(
      Array.from(buildNxdomainResponse(query, 45)),
    );
    expect(upstream.calls).toHaveLength(0);
    expect(errors).toEqual(["vivere:quota_do_error"]);
  });

  it("returns 502 and logs only a static code when upstream fails", async () => {
    const { logger, errors } = createLogger();
    const handler = createWorkerHandler({
      quota: { checkQuota: async () => ({ allowed: true }) },
      fetchUpstream: async () => {
        throw new Error("upstream network failure");
      },
      logger,
      now: () => T0,
    });
    const tracked = buildQuery("x.com", { id: 0x8888 });
    const trackedResponse = await handler(
      getRequest(TOKEN_LAPTOP, tracked),
      { DEVICE_TOKENS },
    );
    expect(trackedResponse.status).toBe(502);
    expect(await trackedResponse.text()).toBe("");
    expect(errors).toEqual(["vivere:upstream_error"]);

    const untracked = buildQuery("example.com", { id: 0x8889 });
    const untrackedResponse = await handler(
      getRequest(TOKEN_LAPTOP, untracked),
      { DEVICE_TOKENS },
    );
    expect(untrackedResponse.status).toBe(502);
    expect(errors).toEqual([
      "vivere:upstream_error",
      "vivere:upstream_error",
    ]);

    const handlerBadStatus = createWorkerHandler({
      quota: { checkQuota: async () => ({ allowed: true }) },
      fetchUpstream: async () => new Response(null, { status: 500 }),
      logger,
      now: () => T0,
    });
    const badStatusResponse = await handlerBadStatus(
      getRequest(TOKEN_LAPTOP, tracked),
      { DEVICE_TOKENS },
    );
    expect(badStatusResponse.status).toBe(502);
    expect(errors).toHaveLength(3);
  });
});

describe("privacy invariants (NFR-3)", () => {
  it("never logs or returns tokens, domains, or quota metadata in error paths", async () => {
    const logs: string[] = [];
    const logger: WorkerLogger = {
      error(message: string) {
        logs.push(message);
      },
    };
    const sensitiveDomain = "private-probe.x.com";
    const query = buildQuery(sensitiveDomain, { id: 0x9999 });

    // Upstream exception error text contains sensitive values; none may leak.
    const upstreamErrorHandler = createWorkerHandler({
      quota: { checkQuota: async () => ({ allowed: true }) },
      fetchUpstream: async () => {
        throw new Error(
          `leak ${sensitiveDomain} ${TOKEN_LAPTOP} usedMs=0 remaining=14400`,
        );
      },
      logger,
      now: () => T0,
    });
    const upstreamFailure = await upstreamErrorHandler(
      getRequest(TOKEN_LAPTOP, query),
      { DEVICE_TOKENS },
    );
    expect(upstreamFailure.status).toBe(502);
    expect(await upstreamFailure.text()).toBe("");
    expect(logs).toEqual(["vivere:upstream_error"]);
    const errorHeaders = Array.from(upstreamFailure.headers)
      .map(([key, value]) => `${key}:${value}`)
      .join("\n");
    expect(errorHeaders).not.toContain(TOKEN_LAPTOP);
    expect(errorHeaders).not.toContain(sensitiveDomain);
    expect(errorHeaders).not.toContain("usedMs");
    expect(errorHeaders).not.toContain("remaining");

    // QuotaDO exception text contains sensitive values; log is static and
    // the returned NXDOMAIN response contains no token/quota metadata.
    const quotaErrorHandler = createWorkerHandler({
      quota: {
        checkQuota: async () => {
          throw new Error(
            `leak ${sensitiveDomain} ${TOKEN_LAPTOP} remaining 14400`,
          );
        },
      },
      fetchUpstream: async () => {
        throw new Error("must not be called for blocked/fail-closed response");
      },
      logger,
      now: () => T0,
    });
    const quotaFailure = await quotaErrorHandler(
      getRequest(TOKEN_LAPTOP, query),
      { DEVICE_TOKENS },
    );
    expect(quotaFailure.status).toBe(200);
    expect(quotaFailure.headers.get("content-type")).toBe(
      "application/dns-message",
    );
    const bodyText = new TextDecoder().decode(
      new Uint8Array(await quotaFailure.arrayBuffer()),
    );
    // DNS responses necessarily echo the queried QNAME in the question
    // section; they must never contain the device token or quota metadata.
    expect(bodyText).not.toContain(TOKEN_LAPTOP);
    expect(bodyText).not.toContain("usedMs");
    expect(bodyText).not.toContain("remaining");
    expect(Array.from(quotaFailure.headers).map(([k, v]) => `${k}:${v}`).join("\n")).not.toContain(
      TOKEN_LAPTOP,
    );

    expect(logs).toEqual([
      "vivere:upstream_error",
      "vivere:quota_do_error",
    ]);
    for (const entry of logs) {
      expect(entry).not.toContain(sensitiveDomain);
      expect(entry).not.toContain(TOKEN_LAPTOP);
      expect(entry).not.toContain("usedMs");
      expect(entry).not.toContain("remaining");
      expect(entry).not.toContain("14400");
    }

    // Auth failures are empty 404s and never echo the supplied token.
    const authFailure = await quotaErrorHandler(
      new Request(`https://vivere.test/t/${TOKEN_LAPTOP}x/dns-query`),
      { DEVICE_TOKENS },
    );
    expect(authFailure.status).toBe(404);
    expect(await authFailure.text()).toBe("");

    // Default logger wiring uses console.error with only the static code.
    const consoleSpy = vi
      .spyOn(console, "error")
      .mockImplementation(() => {});
    try {
      const defaultLoggerHandler = createWorkerHandler({
        quota: { checkQuota: async () => ({ allowed: true }) },
        fetchUpstream: async () => {
          throw new Error(`leak ${sensitiveDomain} ${TOKEN_LAPTOP}`);
        },
        now: () => T0,
      });
      const response = await defaultLoggerHandler(
        getRequest(TOKEN_LAPTOP, query),
        { DEVICE_TOKENS },
      );
      expect(response.status).toBe(502);
      expect(consoleSpy).toHaveBeenCalledTimes(1);
      expect(consoleSpy).toHaveBeenCalledWith("vivere:upstream_error");
      const consoleText = consoleSpy.mock.calls.flat().map(String).join(" ");
      expect(consoleText).not.toContain(sensitiveDomain);
      expect(consoleText).not.toContain(TOKEN_LAPTOP);
      expect(consoleText).not.toContain("remaining");
    } finally {
      consoleSpy.mockRestore();
    }
  });
});
