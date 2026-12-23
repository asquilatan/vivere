/**
 * Per-device token authentication for the Vivere DoH Worker.
 *
 * Route shape (FR-3):
 *   `https://<worker-host>/t/<token>/dns-query`
 *
 * Invariants:
 * - Only the exact path `/t/<token>/dns-query` is accepted. Any other path
 *   (including extra segments, trailing slashes, or missing tokens) yields
 *   `null`, which the Worker maps to `404` before touching `QuotaDO` or the
 *   upstream resolver.
 * - Tokens are compared with a constant-time byte comparison across **all**
 *   configured devices (no early exit, no `===` on secrets). Length
 *   mismatches are incorporated into the accumulated difference so a wrong
 *   length can never match a shared prefix.
 * - `DEVICE_TOKENS` is a Worker secret containing a JSON object mapping
 *   `deviceId` to a 256-bit secret token string, e.g.
 *   `{"laptop":"...","pc":"...","phone1":"...","phone2":"..."}`.
 * - FR-3 token strength: only tokens encoding at least 256 bits are accepted —
 *   either 64+ hex characters or 43+ unpadded base64url characters. Weak or
 *   malformed entries are ignored so misconfiguration fails closed with 404.
 * - This module never logs tokens, URLs, or parse errors.
 */

const encoder = new TextEncoder();

/** One configured device token entry parsed from `DEVICE_TOKENS`. */
export interface DeviceTokenEntry {
  readonly deviceId: string;
  readonly token: string;
}

/**
 * Compare two strings in constant time with respect to their contents.
 *
 * Both values are UTF-8 encoded. The byte loop runs for the longer of the two
 * lengths; a length mismatch is folded into `diff` via XOR so strings of
 * different lengths can never compare equal even when one is a prefix of the
 * other. There is no prefix early-exit and no `===` comparison of secrets.
 */
export function constantTimeEqual(a: string, b: string): boolean {
  return constantTimeEqualBytes(encoder.encode(a), encoder.encode(b));
}

/**
 * Constant-time comparison of two byte arrays.
 *
 * Runs for `max(a.length, b.length)` iterations, padding the shorter side
 * with zero bytes and XOR-ing the lengths into the result. This avoids
 * leaking prefix match length while keeping the loop independent of where
 * the first differing byte occurs.
 */
export function constantTimeEqualBytes(
  a: Uint8Array,
  b: Uint8Array,
): boolean {
  const maxLength = Math.max(a.length, b.length);
  // Length difference sets a non-zero bit immediately; content differences
  // are accumulated without early exit.
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLength; i += 1) {
    const aByte = i < a.length ? a[i]! : 0;
    const bByte = i < b.length ? b[i]! : 0;
    diff |= aByte ^ bByte;
  }
  return diff === 0;
}

/**
 * Extract the raw token segment from an exact `/t/<token>/dns-query` path.
 *
 * Returns `null` for anything else, including empty tokens, extra path
 * segments, trailing slashes, and unrelated endpoints.
 */
export function parseDohPath(pathname: string): string | null {
  if (typeof pathname !== "string") {
    return null;
  }
  const match = /^\/t\/([^/]+)\/dns-query$/.exec(pathname);
  if (match === null) {
    return null;
  }
  const token = match[1];
  return token !== undefined && token.length > 0 ? token : null;
}

/**
 * Whether a token string meets the FR-3 256-bit minimum strength.
 *
 * Accepted forms (no whitespace, no padding):
 * - 64+ hex characters (256+ bits); or
 * - 43+ base64url characters (43 chars * 6 bits = 258 bits, 256+ bits).
 *
 * Because the hex alphabet is a subset of base64url, the single base64url
 * pattern with a 43-char minimum covers both forms; a separate explicit hex
 * branch documents the accepted forms and keeps the intent obvious.
 */
export function isStrongDeviceToken(token: string): boolean {
  if (typeof token !== "string") {
    return false;
  }
  return (
    /^[0-9a-fA-F]{64,}$/.test(token) || /^[A-Za-z0-9_-]{43,}$/.test(token)
  );
}

/**
 * Parse the `DEVICE_TOKENS` secret into authenticated device entries.
 *
 * Invalid or missing JSON returns an empty list (auth fails closed with 404).
 * Non-string/empty token values, tokens weaker than 256 bits (fewer than 64
 * hex or 43 base64url characters, or containing whitespace/invalid chars),
 * and empty device IDs are ignored rather than crashing the Worker.
 */
export function parseDeviceTokens(
  rawDeviceTokens: string | undefined,
): readonly DeviceTokenEntry[] {
  if (typeof rawDeviceTokens !== "string" || rawDeviceTokens.trim() === "") {
    return [];
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawDeviceTokens);
  } catch {
    return [];
  }
  if (
    typeof parsed !== "object" ||
    parsed === null ||
    Array.isArray(parsed)
  ) {
    return [];
  }

  const entries: DeviceTokenEntry[] = [];
  for (const [deviceId, token] of Object.entries(
    parsed as Record<string, unknown>,
  )) {
    if (
      deviceId.trim().length === 0 ||
      typeof token !== "string" ||
      !isStrongDeviceToken(token)
    ) {
      continue;
    }
    entries.push({ deviceId, token });
  }
  return entries;
}

/**
 * Authenticate a DoH request path against all configured per-device tokens.
 *
 * Returns the matched `deviceId` or `null`. All configured tokens are always
 * compared; matching does not short-circuit the loop so timing does not
 * reveal which device matched.
 */
export function authenticateDevice(
  pathname: string,
  rawDeviceTokens: string | undefined,
): string | null {
  const candidate = parseDohPath(pathname);
  if (candidate === null) {
    return null;
  }

  const entries = parseDeviceTokens(rawDeviceTokens);
  if (entries.length === 0) {
    return null;
  }

  const candidateBytes = encoder.encode(candidate);
  let matchedDeviceId: string | null = null;
  for (const entry of entries) {
    const equal = constantTimeEqualBytes(
      candidateBytes,
      encoder.encode(entry.token),
    );
    // Loop intentionally continues through every entry even after a match.
    if (equal) {
      matchedDeviceId = entry.deviceId;
    }
  }
  return matchedDeviceId;
}
