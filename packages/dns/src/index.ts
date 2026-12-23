/**
 * @vivere/dns — RFC 8484 DNS wire protocol utilities.
 *
 * Responsibility (implemented in Milestone 1):
 * - Decode DoH queries from both `GET ?dns=<base64url>` and `POST`
 *   (`application/dns-message`) payloads.
 * - Extract QNAME/QTYPE/QCLASS, including HTTPS/SVCB (type 65) and EDNS0.
 * - Rewrite positive answer TTLs to cap browser cache lifetime for tracked
 *   domains, preserving upstream TTLs for untracked passthrough.
 * - Build synthetic `NXDOMAIN` responses with a short-TTL SOA record.
 *
 * Invariants:
 * - Pure TypeScript over `Uint8Array`/`DataView`; no Node, Bun, or
 *   Cloudflare-specific APIs.
 * - All parsing must bound-check untrusted network input and reject malformed
 *   packets without throwing unexpected runtime errors.
 *
 * Milestone 0: package skeleton only. Protocol logic lands in Milestone 1.
 */

/** Canonical package identifier used by workspace smoke checks. */
export const DNS_PACKAGE_NAME = "@vivere/dns" as const;
