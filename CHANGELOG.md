# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Config:** Added TikTok domains (`tiktok.com`, `tiktokv.com`,
  `tiktokcdn.com`, `tiktokcdn-us.com`, `musical.ly`) to the default `social`
  bucket alongside X and Reddit, with apex/subdomain and suffix-boundary test
  coverage.

### Fixed

- **Repository hygiene:** Ignored the machine-local `.codegraph/` directory
  entirely and removed the tracked `.codegraph/.gitignore` artifact.

## [0.1.0] - 2026-12-24

First release: a zero-app Cloudflare Workers DoH screentime limiter for X and
Reddit on Chrome (Windows and Android).

### Added

- **Repository & tooling (M0):** Git repository with `main` as the default
  branch and a cross-platform `.gitignore`; Bun workspaces monorepo
  (`@vivere/config`, `@vivere/dns`, `@vivere/worker`) with strict shared
  TypeScript configuration (`strict`, `noUncheckedIndexedAccess`,
  `exactOptionalPropertyTypes`, ESM, `bundler` module resolution); root
  scripts for `typecheck`, `test`, `dev`, and `deploy` with
  `trustedDependencies` for `workerd` and `esbuild`; TypeScript, Vitest,
  Wrangler, `@cloudflare/workers-types`, and
  `@cloudflare/vitest-pool-workers`; workspace smoke tests; CodeGraph
  configuration and index; and this changelog.
- **Config & domain logic (M1):** Typed config-as-code with the shared
  `social` bucket (4 hours/week) covering X and Reddit domains, exact/apex
  and strict subdomain matching with case-insensitive/trailing-dot
  normalization, config validation (including unique bucket ids, TTL/quota
  bounds, session-window invariants, and cross-bucket duplicate/nested domain
  overlap rejection), and timezone-aware Monday 00:00 `UTC` weekly
  window/reset calculation using `Intl.DateTimeFormat`.
- **DNS wire protocol (M1):** Pure-TypeScript RFC 8484 GET base64url decoder
  and strict base64url encoder, RFC 1035 header/question parser with
  compression-pointer loop/bounds protection, single-question (`QDCOUNT === 1`)
  and printable-ASCII label validation, positive TTL capping that preserves
  EDNS0 OPT pseudo-RRs (type 41) and HTTPS/SVCB (type 65) answers, and a
  synthetic `NXDOMAIN` + short-TTL SOA response builder.
- **Worker & Durable Object (M2):** Cloudflare Worker DoH endpoint
  `/t/<token>/dns-query` supporting GET and POST `application/dns-message`;
  per-device constant-time token authentication with FR-3 256-bit minimum
  token strength (64+ hex or 43+ base64url chars, fail-closed `404`);
  untracked/probe domain passthrough to upstream DoH with zero `QuotaDO`
  calls and untouched TTLs; single global SQLite-backed `QuotaDO`
  (`idFromName("global")`) with lazy weekly reset, per-device soft
  session-window accounting (`GAP`/`TAIL`), monotonic `lastSeenMs` handling
  against clock rollback, throttled SQLite persistence, and fail-closed
  `NXDOMAIN` on storage errors/timeouts; `wrangler.toml` with free-tier
  SQLite Durable Object migration and disabled observability/query logging.
- **Tests & review hardening (M2/M3):** Unit and integration suites covering
  auth, probe queries, passthrough, shared quota accumulation and exhaustion,
  Monday reset, DO failures, privacy invariants, malformed/multi-question/
  non-ASCII DNS input (`400`), weak tokens (`404`), out-of-order timestamps,
  and cross-bucket nested domain overlap.
- **Documentation & release (M3):** `README.md` with architecture, config-
  as-code editing/redeploy, 256-bit token generation and `DEVICE_TOKENS`
  secret setup, Windows/Android Chrome Secure DNS setup, Cloudflare usage
  alerts and failure behavior, and local development/test commands; annotated
  `v0.1.0` Git tag.
