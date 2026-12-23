# Vivere — Specification

> **Status:** Approved (v0.1.0 target)  
> **Owner:** Personal / Single-user  
> **Timezone:** `UTC`

---

## 1. Overview & Scope

**Vivere** is a personal, single-user screentime limiter built as a Cloudflare Workers DNS-over-HTTPS (DoH) resolver. It enforces a shared weekly time quota for **X (Twitter)** and **Reddit** across all of the user's devices (**Windows and Android**) using Chrome's built-in Secure DNS — requiring **no companion app** in v1.

### Explicit Non-Goals (v1)
- No remaining-quota dashboard, counter, or UI (intentionally hidden to encourage restraint).
- No CLI or web admin panel (all configuration is managed via config-as-code and redeploy).
- No native app / Android VPN app in v1 (deferred unless DNS-only tracking proves too loose).
- No HTTP/HTTPS redirect page on block (plain DNS block is sufficient).
- No anti-tamper / OS-level lockout mechanisms.
- No multi-user support.

---

## 2. User Stories

- **US-1 (Normal browsing within quota):** As the user, when I open X or Reddit in Chrome on any of my devices and still have weekly quota left, the site loads normally.
- **US-2 (Shared weekly cap):** As the user, my time spent on X and Reddit across all my devices counts toward a single shared **4-hour/week** quota.
- **US-3 (Quota exhaustion):** As the user, once my 4 hours are up, opening X or Reddit in Chrome on any device fails to load ("This site can't be reached").
- **US-4 (Weekly reset):** As the user, my 4-hour quota automatically refills every **Monday at 00:00 `UTC`**.
- **US-5 (Blind quota / zero nagging):** As the user, I never see how much quota I have left, so I stay cautious and don't try to optimize or burn every last minute.
- **US-6 (Untracked sites untouched):** As the user, every website other than X and Reddit resolves normally without being blocked or touching quota storage.
- **US-7 (Easy future expansion):** As the user, I can add new sites (e.g., Pinterest), adjust the quota, or tune tracking windows by editing a config file in the repo and redeploying.
- **US-8 (Zero-maintenance client setup):** As the user, I configure Chrome Secure DNS once per device and never have to run a background app or drain my phone battery.

---

## 3. Functional Requirements (FR)

- **FR-1 (RFC 8484 DoH Resolver):** The Worker must serve DNS-over-HTTPS supporting both `GET ?dns=<base64url>` and `POST` (`application/dns-message`), forwarding all record types (including `A`, `AAAA`, `HTTPS`/`SVCB` type 65, and EDNS0) to an upstream DoH resolver (e.g., Cloudflare `1.1.1.1`).
- **FR-2 (Chrome Setup Probe Support):** The Worker must respond with valid upstream DNS answers for arbitrary/probe hostnames so Chrome's custom DoH validation passes on both Windows and Android.
- **FR-3 (Per-Device Token Auth):** Requests must include a valid 256-bit secret token in the URL path (`/t/<token>/dns-query`), verified with constant-time comparison against Cloudflare Worker secrets. Requests with missing or invalid tokens return `404` immediately without touching storage or upstream DNS.
- **FR-4 (Domain Matching & Config-as-Code):** Tracked sites and quota buckets are defined in a typed config file in the monorepo. Initial bucket: `social` = **4 hours (14,400 s)/week** covering X (`x.com`, `twitter.com`, `*.twimg.com`, `t.co`, etc.), Reddit (`reddit.com`, `*.reddit.com`, `*.redd.it`, `*.redditmedia.com`, `*.redditstatic.com`, etc.), and TikTok (`tiktok.com`, `tiktokv.com`, `tiktokcdn.com`, `tiktokcdn-us.com`, `musical.ly`).
- **FR-5 (Untracked Passthrough):** Queries for domains outside any configured bucket must proxy straight to upstream DNS without invoking quota storage, preserving upstream TTLs.
- **FR-6 (Soft Session-Window Time Accounting):**
  - Tracked-domain queries are forwarded to a single strongly-consistent quota store (`QuotaDO`).
  - Usage is counted in soft **1–3 minute session windows** per device (configurable `gapSeconds` and `tailSeconds`, e.g., `GAP = 120–180s`, `TAIL = 30–60s`):
    - New session (or gap > `GAP`): add `TAIL` immediately and record `lastSeen`.
    - Active session (gap ≤ `GAP`): add `min(now - lastSeen, GAP)` and update `lastSeen`.
  - Tracked responses have their positive DNS TTL capped (e.g., `60s`) so active sessions refresh periodically and blocking takes effect shortly after exhaustion.
- **FR-7 (Blocking Response):** When `usedMs >= quotaMs`, tracked-domain queries return `NXDOMAIN` with a synthetic SOA record (`TTL = 30–60s`) to prevent browser retry storms while allowing quick unblock after Monday reset.
- **FR-8 (Lazy Weekly Reset):** On every tracked-domain check, if `now >= nextResetMs` (computed for **Monday 00:00 `UTC`**, timezone configurable), reset `usedMs = 0`, clear active sessions, and advance `nextResetMs` to the following Monday 00:00.
- **FR-9 (Fail-Closed on Storage Error):** If `QuotaDO` throws or times out while the Worker is healthy, tracked domains fail closed (`NXDOMAIN`) while untracked domains continue resolving normally.

---

## 4. Non-Functional Requirements (NFR)

- **NFR-1 (Battery & Device Resources):** Zero additional battery or RAM overhead on Windows and Android in v1 (relying solely on Chrome's native DoH stack).
- **NFR-2 (Cloudflare Free Tier Budget):**
  - Stay comfortably within Cloudflare's free tier (**100,000 Worker requests/day**, **10 ms CPU/req**, **100k DO requests/day**, **13,000 GB-s DO duration/day**).
  - Never call `QuotaDO` for untracked domains.
  - Throttle SQLite persistence inside `QuotaDO` (persist only on state delta / throttled interval) to minimize storage writes.
- **NFR-3 (Privacy & Zero Query Logging):** Never log queried domain names, full URLs, tokens, or remaining quota. Only log minimal, sanitized error events (e.g., upstream timeout, storage exception). Keep Workers Logpush/Logs disabled.
- **NFR-4 (Consistency):** Quota accounting across all devices must be strongly consistent (no lost updates from concurrent browsing on phone + PC), achieved via a single global Durable Object (`QuotaDO`).
- **NFR-5 (Latency):** Untracked DNS queries should add minimal overhead (single edge Worker hop + upstream DoH).
- **NFR-6 (Accuracy Expectation):** Soft limiter accuracy of ~±1–3 minutes per session is explicitly acceptable to keep resource and free-tier usage minimal.
- **NFR-7 (Reliability & Known Failure Mode):** If the Worker itself is unreachable or exceeds 100k/day, Chrome's custom Secure DNS fails closed globally until recovery or manual toggle; Cloudflare usage alerts must be enabled.

---

## 5. Architecture & Tech Stack

- **Client layer (v1):** Chrome Secure DNS (`Use secure DNS` → Custom provider `https://<worker-host>/t/<device-token>/dns-query`) on Windows and Android devices, with Android system Private DNS set to Off/Automatic and Chrome "Preload pages" disabled to cut unnecessary DNS prefetch noise.
- **Edge layer:** Cloudflare Worker (TypeScript) handling auth, RFC 8484 DNS wire parsing/encoding, domain matching, TTL rewriting, and upstream DoH proxying.
- **State layer:** Single SQLite-backed Durable Object (`QuotaDO`, `idFromName("global")`) storing `{ weekStartMs, nextResetMs, usedMs, sessions }`.
- **Monorepo & Tooling:**
  - **Package manager / workspace / scripts:** Bun (`trustedDependencies` configured for `workerd`/`esbuild`), Wrangler invoked under Node for CFW deploy/dev.
  - **Workspace layout:**
    - `packages/config` — typed site buckets, quota limits, timezone (`UTC`), `GAP`/`TAIL` tuning, and domain-matching helpers.
    - `packages/dns` — pure-TS RFC 8484 DNS wire parser, TTL rewriter, NXDOMAIN+SOA builder.
    - `packages/worker` — Cloudflare Worker + `QuotaDO` implementation and `wrangler.toml`.
  - **Engineering standards:**
    - Thorough JSDoc/inline comment documentation explaining invariants and DNS/CFW nuances.
    - Automated unit + Worker integration tests (`vitest` / `@cloudflare/vitest-pool-workers`).
    - **CodeGraph** configured for the repo.
    - **Git + Semantic Versioning** (`v0.1.0`, tags, `CHANGELOG.md`, GitHub releases).

---

## 6. SDLC Milestones

### Milestone 0 — Repository, Monorepo & Tooling Bootstrap
- **Goal:** Establish a clean, reproducible monorepo with Git, Bun workspaces, TypeScript config, Vitest test harness, CodeGraph configuration, and SemVer scaffolding.
- **Deliverables:**
  - Initialized Git repo with `.gitignore`, root `package.json` (Bun workspaces + `trustedDependencies` for `workerd`/`esbuild`), `tsconfig.base.json`, and workspace skeletons (`packages/config`, `packages/dns`, `packages/worker`).
  - CodeGraph setup/config for the repository.
  - `CHANGELOG.md` initialized following Keep a Changelog + SemVer conventions.
  - Smoke test proving `bun install` and test runner work cleanly on Windows.
- **Exit Criteria:** Clean `git status`, green smoke tests, CodeGraph indexed/configured.

### Milestone 1 — Core Domain Config & DNS Wire Protocol (`packages/config`, `packages/dns`)
- **Goal:** Build and thoroughly test all pure, runtime-agnostic logic before wiring Cloudflare Workers.
- **Deliverables:**
  - `packages/config`: typed schema for buckets, domains (exact + wildcard suffix matching), weekly quota, `UTC` Monday 00:00 reset calculation, `gapSeconds`/`tailSeconds`, and initial `social` bucket (X + Reddit + TikTok).
  - `packages/dns`: RFC 8484 query decoding (GET base64url + POST binary), QNAME extraction, positive TTL capping/rewriting, and synthetic `NXDOMAIN` + short-TTL SOA response builder.
  - Comprehensive unit tests covering edge cases (case-insensitivity, trailing dots, subdomains, type 65 HTTPS/SVCB, EDNS0, Monday boundary & timezone math, malformed packets).
  - Thorough JSDoc + inline invariant comments.
- **Exit Criteria:** 100% of unit tests pass; typecheck clean.

### Milestone 2 — Cloudflare Worker & `QuotaDO` (`packages/worker`)
- **Goal:** Implement the DoH Worker endpoint and SQLite-backed Durable Object with full integration tests.
- **Deliverables:**
  - Constant-time per-device token auth (`/t/<token>/dns-query`), returning `404` on invalid/missing token without touching storage or upstream.
  - Untracked domain passthrough to upstream DoH (`1.1.1.1`) with zero DO calls and zero query logging.
  - `QuotaDO` (SQLite-backed) implementing lazy Monday 00:00 `UTC` reset, per-device soft session-window accounting (`GAP`/`TAIL`), throttled SQLite persistence, and fail-closed `NXDOMAIN` on DO errors.
  - `wrangler.toml` configured for Cloudflare Workers free tier (SQLite DO migration, no query logging).
  - Worker + DO integration tests (`@cloudflare/vitest-pool-workers` or Node Vitest fallback) covering auth, probe queries, passthrough, quota accumulation across multiple devices, exhaustion -> `NXDOMAIN`, Monday reset, and DO failure -> fail-closed.
- **Exit Criteria:** All unit + integration tests pass; local `wrangler dev` serves live DoH queries cleanly.

### Milestone 3 — Documentation, Verification & `v0.1.0` Release
- **Goal:** Finalize setup documentation, verify end-to-end on real devices, and cut `v0.1.0`.
- **Deliverables:**
  - `README.md` covering architecture overview, config-as-code editing & redeploy steps, Cloudflare secret setup (generating 256-bit per-device tokens), Chrome Secure DNS setup for Windows & Android (including disabling Android Private DNS and Chrome Preload pages), and Cloudflare 100k/day usage alert setup.
  - Pre-release empirical checks:
    1. Custom DoH URL with path token saves and passes Chrome probe on Windows and Android.
    2. Untracked sites resolve normally; X & Reddit count toward shared quota and block cleanly on exhaustion.
  - `CHANGELOG.md` updated for `v0.1.0`, annotated Git tag `v0.1.0` created.
- **Exit Criteria:** All tests green, `v0.1.0` tagged, ready to deploy and release.

### Milestone 4 — Post-Deploy Observation & Tuning (`v0.1.x`)
- **Goal:** Validate real-world accuracy and Cloudflare free-tier headroom across multiple devices for one full week.
- **Deliverables:**
  - Monitor daily Cloudflare Worker request count vs. 100k/day free limit.
  - Observe real X & Reddit DNS refresh behavior under 60s TTL; tune `gapSeconds` / `tailSeconds` in `packages/config` if needed.
  - Decide whether v1 zero-app DoH is sufficient long-term or if a v2 companion app is ever warranted.
