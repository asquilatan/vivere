# Vivere

Vivere is a personal, single-user screentime limiter built as a Cloudflare
Workers DNS-over-HTTPS (DoH) resolver. It enforces a shared weekly time quota
for tracked sites (initially **X**, **Reddit**, and **TikTok**) across all of your devices
using **Chrome's built-in Secure DNS** — no companion app, no VPN, no extra
battery drain.

- **Zero-app client:** Configure Chrome once on each device with a per-device
  DoH URL. Android Private DNS is turned off so Chrome is the only resolver.
- **Shared weekly quota:** All devices share one 4-hour/week `social` bucket,
  resetting every **Monday at 00:00 `UTC`**.
- **Blind quota:** There is no dashboard, CLI, or admin UI. You never see
  remaining time, so you cannot optimize or burn it deliberately.
- **Cloudflare free tier:** Designed to stay well inside 100,000 Worker
  requests/day, 10 ms CPU/request, and the free SQLite Durable Object limits.
- **Privacy:** Queried domains, URLs, tokens, and quota state are never logged.

## Architecture

```
packages/config  — Typed config-as-code: buckets, domains, quota, timezone,
                   GAP/TAIL session tuning, matching + reset math (pure TS)
packages/dns     — RFC 8484/1035 DNS wire parser, TTL capper, synthetic
                   NXDOMAIN + SOA builder (pure TS)
packages/worker  — Cloudflare Worker entrypoint, constant-time per-device auth,
                   RFC 8484 GET/POST handler, upstream DoH proxy, and the
                   single global SQLite-backed QuotaDO Durable Object
```

Request flow:

1. Chrome requests `https://<your-worker>/t/<device-token>/dns-query`
   (GET `?dns=<base64url>` or POST `application/dns-message`).
2. The Worker verifies the per-device token in constant time. Invalid or
   missing tokens return an empty `404` without touching storage or upstream.
3. The query is parsed and matched against configured buckets.
   - **Untracked domains** (including Chrome's validation probes) are proxied
     directly to upstream DoH (`https://1.1.1.1/dns-query`) with TTLs untouched
     and zero Durable Object calls.
   - **Tracked domains** call the single global `QuotaDO` (`idFromName("global")`)
     for soft session-window accounting. Allowed queries are proxied upstream
     with positive TTLs capped (default `60s`) so blocking takes effect promptly.
4. When the shared weekly quota is exhausted (or `QuotaDO` fails/times out),
   tracked domains return `NXDOMAIN` with a short-TTL synthetic SOA (default
   `45s`). Untracked domains keep resolving normally even during a DO failure.

## Editing config-as-code

All configuration lives in [`packages/config/src/index.ts`](packages/config/src/index.ts).
Edit `DEFAULT_CONFIG`, commit, and redeploy:

```ts
export const DEFAULT_CONFIG: VivereConfig = {
  timezone: "UTC",
  upstreamDohUrl: "https://1.1.1.1/dns-query",
  trackedPositiveTtlSeconds: 60,
  blockedNegativeTtlSeconds: 45,
  buckets: [
    {
      id: "social",
      weeklyQuotaSeconds: 14_400, // 4 hours/week shared across devices
      session: {
        gapSeconds: 150, // inactivity beyond this starts a new session
        tailSeconds: 45, // charged immediately when a session starts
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
```

Common edits:

- **Add a site** (e.g. Pinterest): add `"pinterest.com"` and any required
  subdomains (e.g. `"pinimg.com"`) to the appropriate bucket's `domains`
  array. A domain entry covers its apex and all subdomains. The same
  domain may not appear in two buckets, and domains in different buckets
  may not be nested/overlapping (e.g. `a.example.com` and `example.com`).
- **Change quota:** adjust `weeklyQuotaSeconds` (e.g. `7200` for 2 hours).
- **Tune tracking windows:** adjust `gapSeconds` / `tailSeconds`
  (`tailSeconds <= gapSeconds`). Larger gaps/tails are slightly stricter.
- **Change reset timezone:** set `timezone` to any IANA zone; weekly reset
  is always Monday 00:00 local time.

Redeploy after editing:

```bash
bun run deploy
# or
bunx wrangler deploy --config packages/worker/wrangler.toml
```

## Deploying and setting device tokens

You need a Cloudflare account and `bun install` completed. First deploy (or
deploy after pulling changes):

```bash
bun install
bun run deploy
```

Create the `DEVICE_TOKENS` Worker secret. It is a JSON object mapping each
device ID to its own **256-bit token**. Tokens must be at least 64 hex
characters or 43 base64url characters; weak or malformed entries are ignored
and fail closed with `404`.

Generate a 256-bit hex token:

```powershell
# PowerShell (Windows PowerShell 5.1+ / PowerShell 7+)
$b = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
($b | ForEach-Object { $_.ToString("x2") }) -join ""
```

```bash
# Node one-liner (any OS with Node 18+)
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Generate one token per device, then build a JSON object such as:

```json
{"device1":"<64-hex-token>","device2":"<64-hex-token>"}
```

Set it as a Worker secret (Wrangler prompts for the value; paste the whole JSON
object on one line):

```bash
bunx wrangler secret put DEVICE_TOKENS --config packages/worker/wrangler.toml
```

For local development only, you can instead put the same value in
`packages/worker/.dev.vars` (ignored by Git):

```
DEVICE_TOKENS={"device1":"<64-hex-token>"}
```

Never commit real tokens or a `.dev.vars` file.

## Client setup

On each device, configure Chrome Secure DNS with that device's unique URL:

```
https://<your-worker-subdomain>.workers.dev/t/<device-token>/dns-query
```

### Windows Chrome

1. Open Chrome → **Settings** → **Privacy and security** → **Security**.
2. Under **Use secure DNS**, select **With: Custom**.
3. Enter:
   `https://<your-worker-subdomain>.workers.dev/t/<device-token>/dns-query`
4. Save / leave the settings page. Chrome validates the custom provider with a
   probe hostname (supported by the Worker) and starts using it immediately.

### Android Chrome

1. **Disable Android system Private DNS** so it does not bypass Chrome:
   **Settings** → **Network & internet** → **Private DNS** → set to
   **Off** or **Automatic**. (Older Android: Settings → Privacy → Private DNS.)
2. Open Chrome → **Settings** → **Privacy and security** → **Use secure DNS**.
3. Select **With: Custom** and enter:
   `https://<your-worker-subdomain>.workers.dev/t/<device-token>/dns-query`
4. Disable Chrome **Preload pages** to cut unnecessary DNS prefetch noise:
   Chrome **Settings** → **Performance** → **Preload pages** → **Off**
   (wording varies slightly by Chrome version).

Notes:

- Use a different token per device so sessions are tracked per device.
- Android Private DNS must stay off/automatic; otherwise Chrome's custom DoH
  setting is not the active resolver.
- If the URL is wrong or the token is missing/weak, the Worker returns `404`
  and Chrome will fail to validate the provider.

## Cloudflare usage alerts and failure behavior

The Cloudflare Workers free tier includes **100,000 Worker requests/day**.
Once that limit is exceeded, requests fail until the daily reset. Vivere's
security model relies on that cliff being visible: **enable billing/usage
alerts** in the Cloudflare dashboard (Notifications / Workers & Pages →
Metrics) and check usage after the first week.

Known behavior:

- **Soft limiter accuracy:** Time is billed in soft `GAP`/`TAIL` session
  windows per device; accuracy is approximately ±1–3 minutes per session by
  design to keep request and Durable Object usage low.
- **No remaining quota display:** Quota is intentionally hidden; the only
  signal is that X/Reddit/TikTok stop resolving once exhausted, and start working
  again after Monday 00:00 `UTC`.
- **Outage / limit exhaustion:** If the Worker is unreachable, exceeds the
  free-tier daily limit, or DNS fails, Chrome's custom Secure DNS fails
  closed globally (all sites) until the Worker recovers or you manually
  switch Secure DNS off/automatic. Untracked domains only pass through while
  the Worker itself is healthy.
- **DO failure:** If the `QuotaDO` throws or times out while the Worker is
  healthy, tracked domains fail closed to `NXDOMAIN` while untracked domains
  continue resolving normally.
- **No query logging:** Observability is disabled in `wrangler.toml`. Do not
  enable Logpush/Workers Logs for this Worker if you want the zero-logging
  privacy guarantee.

## Local development and testing

```bash
bun install          # install workspace dependencies
bun run typecheck    # TypeScript strict typecheck across packages + tests
bun run test         # run Vitest unit/integration tests
bun run dev          # run local wrangler dev (real workerd + SQLite DO)
bun run deploy       # deploy the Worker to Cloudflare
```

For local `wrangler dev`, create a temporary `packages/worker/.dev.vars` with
a valid 256-bit `DEVICE_TOKENS` JSON value, then remove it when finished.

Example local DoH query (replace `<token>` with a token from your local
`.dev.vars`):

```bash
bunx wrangler dev --config packages/worker/wrangler.toml
# In another terminal, using the base64url-encoded DNS query of your choice:
# GET http://localhost:8787/t/<token>/dns-query?dns=<base64url>
```
