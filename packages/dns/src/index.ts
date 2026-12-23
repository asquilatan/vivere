/**
 * @vivere/dns — RFC 8484 / RFC 1035 DNS wire protocol utilities.
 *
 * Responsibility:
 * - Decode DoH queries from both `GET ?dns=<base64url>` and `POST`
 *   (`application/dns-message`) payloads.
 * - Extract QNAME/QTYPE/QCLASS, including HTTPS/SVCB (type 65) and EDNS0.
 * - Rewrite positive answer TTLs to cap browser cache lifetime for tracked
 *   domains, preserving upstream TTLs for untracked passthrough.
 * - Build synthetic `NXDOMAIN` responses with a short-TTL SOA record.
 *
 * Invariants:
 * - Pure TypeScript over `Uint8Array`/`DataView`; no Node `Buffer`, Bun, or
 *   Cloudflare-specific APIs. All multi-byte DNS fields are network byte order.
 * - All parsing bounds-checks untrusted network input and rejects malformed
 *   packets with {@link DnsPacketError} rather than leaking `RangeError`s.
 * - Functions that transform packets treat their input as immutable.
 */

/** Canonical package identifier used by workspace smoke checks. */
export const DNS_PACKAGE_NAME = "@vivere/dns" as const;

/** DNS header length in bytes (RFC 1035 §4.1.1). */
const DNS_HEADER_LENGTH = 12;

/** OPT pseudo-RR type (EDNS0, RFC 6891). */
const DNS_TYPE_OPT = 41;

/** SOA RR type (RFC 1035 §3.3.13). */
const DNS_TYPE_SOA = 6;

/** IN class. */
const DNS_CLASS_IN = 1;

/** DNS NXDOMAIN response code. */
const DNS_RCODE_NXDOMAIN = 3;

/**
 * Error thrown for malformed base64url input or malformed/truncated DNS
 * packets. Keeping a dedicated error type lets Worker handlers map parsing
 * failures to a clean `400`/`502` without logging domain names.
 */
export class DnsPacketError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DnsPacketError";
  }
}

const BASE64URL_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** Map an ASCII code to its base64url 6-bit value, or -1 if invalid. */
function base64UrlValue(code: number): number {
  if (code >= 65 && code <= 90) return code - 65; // A-Z
  if (code >= 97 && code <= 122) return code - 97 + 26; // a-z
  if (code >= 48 && code <= 57) return code - 48 + 52; // 0-9
  if (code === 45) return 62; // '-'
  if (code === 95) return 63; // '_'
  return -1;
}

/**
 * Decode a strict, unpadded RFC 4648 base64url string (as used by RFC 8484
 * `GET ?dns=`).
 *
 * Rejects padding (`=`), standard base64 characters (`+`, `/`), whitespace,
 * lengths congruent to 1 mod 4, and non-canonical trailing bits. No Node
 * `Buffer` is used so this works identically in workerd/Node/Bun.
 */
export function decodeBase64Url(input: string): Uint8Array {
  if (typeof input !== "string") {
    throw new DnsPacketError("base64url input must be a string");
  }
  const length = input.length;
  if (length === 0) {
    return new Uint8Array(0);
  }
  if (length % 4 === 1) {
    throw new DnsPacketError("Invalid base64url length");
  }

  const outputLength = Math.floor((length * 3) / 4);
  const output = new Uint8Array(outputLength);
  let outIndex = 0;
  let buffer = 0;
  let bits = 0;

  for (let i = 0; i < length; i += 1) {
    const value = base64UrlValue(input.charCodeAt(i));
    if (value < 0) {
      throw new DnsPacketError("Invalid character in base64url input");
    }
    // Keep only the unconsumed bits so `buffer` never exceeds 13 bits.
    buffer = (buffer << 6) | value;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      output[outIndex] = (buffer >> bits) & 0xff;
      outIndex += 1;
      buffer &= (1 << bits) - 1;
    }
  }

  // Canonical RFC 4648 encodings have zero unused low-order bits.
  if (bits > 0 && buffer !== 0) {
    throw new DnsPacketError("Non-canonical base64url trailing bits");
  }

  return output;
}

/**
 * Encode bytes as unpadded RFC 4648 base64url without any Node/Web-specific
 * helpers. Used for tests and, if ever needed, DoH `GET` URL construction.
 */
export function encodeBase64Url(bytes: Uint8Array): string {
  if (!(bytes instanceof Uint8Array)) {
    throw new DnsPacketError("encodeBase64Url expects a Uint8Array");
  }
  let result = "";
  const length = bytes.length;
  for (let i = 0; i < length; i += 3) {
    const b0 = bytes[i]!;
    const hasB1 = i + 1 < length;
    const hasB2 = i + 2 < length;
    const b1 = hasB1 ? bytes[i + 1]! : 0;
    const b2 = hasB2 ? bytes[i + 2]! : 0;

    result += BASE64URL_ALPHABET[(b0 >> 2) & 0x3f]!;
    result += BASE64URL_ALPHABET[((b0 & 0x03) << 4) | ((b1 >> 4) & 0x0f)]!;
    if (hasB1) {
      result +=
        BASE64URL_ALPHABET[((b1 & 0x0f) << 2) | ((b2 >> 6) & 0x03)]!;
    }
    if (hasB2) {
      result += BASE64URL_ALPHABET[b2 & 0x3f]!;
    }
  }
  return result;
}

interface DecodedName {
  /** Normalized lowercase name without a trailing dot ("" for root). */
  name: string;
  /** Offset immediately after the encoded name field in the original stream. */
  nextOffset: number;
}

/**
 * Decode a DNS name starting at `startOffset`, following RFC 1035 compression
 * pointers.
 *
 * Pointer-loop protection: every visited stream offset is recorded in a Set;
 * revisiting one (e.g. a self-referential pointer or A->B->A cycle) throws
 * {@link DnsPacketError}. Each byte read is bounds-checked against the packet
 * length, and total uncompressed name length is capped at 255 bytes.
 *
 * `nextOffset` always advances past the *original* encoding: for a pointer it
 * is the offset after the two pointer bytes, never the pointer target.
 */
function decodeName(packet: Uint8Array, startOffset: number): DecodedName {
  const length = packet.length;
  let offset = startOffset;
  let nextOffset = -1;
  let jumped = false;
  let totalLabelBytes = 0;
  const labels: string[] = [];
  const visited = new Set<number>();

  while (true) {
    if (offset < 0 || offset >= length) {
      throw new DnsPacketError("Truncated DNS name");
    }
    if (visited.has(offset)) {
      throw new DnsPacketError("DNS compression pointer loop detected");
    }
    visited.add(offset);

    const labelLength = packet[offset]!;
    if (labelLength === 0) {
      if (!jumped) {
        nextOffset = offset + 1;
      }
      break;
    }

    const labelType = labelLength & 0xc0;
    if (labelType === 0xc0) {
      // Compression pointer: 14-bit offset to an earlier name location.
      if (offset + 1 >= length) {
        throw new DnsPacketError("Truncated DNS compression pointer");
      }
      const pointer = ((labelLength & 0x3f) << 8) | packet[offset + 1]!;
      if (pointer >= length) {
        throw new DnsPacketError("DNS compression pointer out of bounds");
      }
      if (!jumped) {
        nextOffset = offset + 2;
        jumped = true;
      }
      offset = pointer;
      continue;
    }
    if (labelType !== 0) {
      // 0x40 and 0x80 are reserved label types; reject them.
      throw new DnsPacketError("Unsupported DNS label type");
    }

    // labelLength <= 63 because the top two bits are zero.
    if (labelLength > 63) {
      throw new DnsPacketError("DNS label exceeds 63 bytes");
    }
    const labelStart = offset + 1;
    const labelEnd = labelStart + labelLength;
    if (labelEnd > length) {
      throw new DnsPacketError("Truncated DNS label");
    }
    // DNS labels in hostnames are ASCII/punycode. Only printable, non-space
    // ASCII bytes (0x21..0x7e) are accepted so parsed QNAMEs are guaranteed
    // to be safe for `encodeName` and response building. Anything else
    // (non-ASCII bytes, control bytes, embedded NUL) is rejected here.
    let label = "";
    for (let i = labelStart; i < labelEnd; i += 1) {
      const byte = packet[i]!;
      if (byte < 0x21 || byte > 0x7e) {
        throw new DnsPacketError("Non-printable DNS label byte");
      }
      label += String.fromCharCode(byte);
    }
    labels.push(label);
    totalLabelBytes += labelLength + 1;
    if (totalLabelBytes > 255) {
      throw new DnsPacketError("DNS name exceeds 255 bytes");
    }
    offset = labelEnd;
  }

  if (nextOffset < 0) {
    throw new DnsPacketError("Malformed DNS name");
  }

  return { name: labels.join(".").toLowerCase(), nextOffset };
}

/** Parsed fields of an inbound DNS query message. */
export interface ParsedDnsQuery {
  /** 16-bit transaction ID from the query header. */
  readonly id: number;
  /** Normalized lowercase QNAME without trailing dot ("" for root). */
  readonly qname: string;
  /** Query type (e.g. 1 = A, 28 = AAAA, 65 = HTTPS/SVCB). */
  readonly qtype: number;
  /** Query class (typically 1 = IN). */
  readonly qclass: number;
  /** Recursion Desired flag from the query header. */
  readonly rd: boolean;
  /** Byte offset immediately after the first question's QCLASS field. */
  readonly questionEndOffset: number;
}

/**
 * Validate and parse the header + question of an RFC 1035 DNS query.
 *
 * Requires at least a 12-byte header, `QR === 0` (a query, not a response),
 * and exactly one question (`QDCOUNT === 1`, the standard DNS/DoH single-
 * question invariant). Labels must contain only printable, non-space ASCII
 * bytes (0x21..0x7e) so the QNAME round-trips safely through {@link encodeName}.
 * Extracts the question using compression-pointer-safe name decoding. Throws
 * {@link DnsPacketError} on any malformed, multi-question, or truncated input.
 */
export function parseDnsQuery(packet: Uint8Array): ParsedDnsQuery {
  if (!(packet instanceof Uint8Array)) {
    throw new DnsPacketError("DNS packet must be a Uint8Array");
  }
  if (packet.length < DNS_HEADER_LENGTH) {
    throw new DnsPacketError("DNS packet shorter than 12-byte header");
  }

  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
  const id = view.getUint16(0);
  const flags = view.getUint16(2);
  const qdcount = view.getUint16(4);

  const isResponse = (flags & 0x8000) !== 0;
  if (isResponse) {
    throw new DnsPacketError("Expected a DNS query (QR=0), got a response");
  }
  if (qdcount !== 1) {
    throw new DnsPacketError("DNS query must contain exactly one question");
  }
  const rd = (flags & 0x0100) !== 0;

  const { name: qname, nextOffset } = decodeName(packet, DNS_HEADER_LENGTH);
  if (nextOffset + 4 > packet.length) {
    throw new DnsPacketError("Truncated DNS question section");
  }
  const qtype = view.getUint16(nextOffset);
  const qclass = view.getUint16(nextOffset + 2);
  const questionEndOffset = nextOffset + 4;

  return { id, qname, qtype, qclass, rd, questionEndOffset };
}

/**
 * Cap positive DNS TTLs in a response packet to `maxTtlSeconds`.
 *
 * Walks Header -> Questions -> Answer RRs -> Authority RRs -> Additional RRs,
 * validating compression pointers in owner names and using RDLENGTH to skip
 * RDATA (which may itself contain compressed names, e.g. CNAME/NS/SOA).
 * All RRs except OPT are capped to `min(existingTtl, maxTtlSeconds)`.
 *
 * **Critical OPT invariant (RFC 6891):** The 32-bit "TTL" field of an OPT
 * pseudo-RR (TYPE 41) is NOT a cache TTL — it packs EDNS0 extended RCODE,
 * version, and flags (e.g. the DO bit). Rewriting it would corrupt EDNS0
 * negotiation, so TYPE 41 records are detected and left byte-for-byte
 * untouched. This is why the walker must inspect TYPE before touching TTL.
 *
 * The input packet is never mutated: work happens on a fresh copy.
 */
export function rewritePositiveTtl(
  responsePacket: Uint8Array,
  maxTtlSeconds: number,
): Uint8Array {
  if (!(responsePacket instanceof Uint8Array)) {
    throw new DnsPacketError("DNS packet must be a Uint8Array");
  }
  if (responsePacket.length < DNS_HEADER_LENGTH) {
    throw new DnsPacketError("DNS packet shorter than 12-byte header");
  }
  if (!Number.isFinite(maxTtlSeconds) || maxTtlSeconds < 0) {
    throw new DnsPacketError("maxTtlSeconds must be a non-negative finite number");
  }
  const cap = Math.min(Math.floor(maxTtlSeconds), 0xffffffff);

  // Copy first so the caller's buffer is guaranteed immutable.
  const output = responsePacket.slice();
  const view = new DataView(output.buffer, output.byteOffset, output.byteLength);
  const qdcount = view.getUint16(4);
  const ancount = view.getUint16(6);
  const nscount = view.getUint16(8);
  const arcount = view.getUint16(10);

  let offset = DNS_HEADER_LENGTH;

  // Skip Question section (QNAME + QTYPE + QCLASS per entry).
  for (let i = 0; i < qdcount; i += 1) {
    const { nextOffset } = decodeName(output, offset);
    if (nextOffset + 4 > output.length) {
      throw new DnsPacketError("Truncated DNS question section");
    }
    offset = nextOffset + 4;
  }

  // Walk Answer, Authority, and Additional RRs. Each RR is:
  // NAME (variable) | TYPE (2) | CLASS (2) | TTL (4) | RDLENGTH (2) | RDATA.
  const totalRecords = ancount + nscount + arcount;
  for (let i = 0; i < totalRecords; i += 1) {
    const { nextOffset } = decodeName(output, offset);
    // TYPE + CLASS + TTL + RDLENGTH = 10 bytes fixed after the owner name.
    if (nextOffset + 10 > output.length) {
      throw new DnsPacketError("Truncated DNS resource record header");
    }
    const type = view.getUint16(nextOffset);
    const ttlOffset = nextOffset + 4;
    const rdlength = view.getUint16(nextOffset + 8);
    const rdataStart = nextOffset + 10;
    const rdataEnd = rdataStart + rdlength;
    if (rdataEnd > output.length) {
      throw new DnsPacketError("Truncated DNS resource record RDATA");
    }

    // Never touch OPT (TYPE 41): its 32-bit "TTL" field is EDNS0 extended
    // RCODE/version/flags, not a cache lifetime.
    if (type !== DNS_TYPE_OPT) {
      const existingTtl = view.getUint32(ttlOffset);
      if (existingTtl > cap) {
        view.setUint32(ttlOffset, cap);
      }
    }

    offset = rdataEnd;
  }

  return output;
}

/**
 * Encode an uncompressed DNS name from a normalized dot-separated string.
 * Root ("") encodes as the single zero-length label byte.
 */
function encodeName(name: string): Uint8Array {
  if (name.length === 0) {
    return new Uint8Array([0]);
  }
  const labels = name.split(".");
  const bytes: number[] = [];
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) {
      throw new DnsPacketError("Invalid DNS name for encoding");
    }
    bytes.push(label.length);
    for (let i = 0; i < label.length; i += 1) {
      const code = label.charCodeAt(i);
      if (code > 0x7f) {
        throw new DnsPacketError("Non-ASCII DNS name for encoding");
      }
      bytes.push(code);
    }
  }
  bytes.push(0);
  if (bytes.length > 255) {
    throw new DnsPacketError("Encoded DNS name exceeds 255 bytes");
  }
  return Uint8Array.from(bytes);
}

/**
 * Build an RFC 1035 NXDOMAIN (RCODE = 3) response for a query.
 *
 * Header mirrors the query's transaction ID and RD flag, sets QR=1, RA=1,
 * RCODE=3, ANCOUNT=0, NSCOUNT=1, ARCOUNT=0. The raw question section is copied
 * from the query so the response matches for A, AAAA, HTTPS/SVCB (type 65),
 * etc.
 *
 * Authority section contains a synthetic SOA with TTL = `negativeTtlSeconds`
 * and SOA MINIMUM = `negativeTtlSeconds`. RFC 2308 negative caching uses the
 * minimum of the SOA TTL and MINIMUM, so this short bound lets Chrome cache
 * the NXDOMAIN briefly instead of hammering the resolver while still picking
 * up the Monday reset quickly.
 */
export function buildNxdomainResponse(
  queryPacket: Uint8Array,
  negativeTtlSeconds: number,
): Uint8Array {
  if (!(queryPacket instanceof Uint8Array)) {
    throw new DnsPacketError("DNS packet must be a Uint8Array");
  }
  if (queryPacket.length < DNS_HEADER_LENGTH) {
    throw new DnsPacketError("DNS packet shorter than 12-byte header");
  }
  if (
    !Number.isFinite(negativeTtlSeconds) ||
    !Number.isInteger(negativeTtlSeconds) ||
    negativeTtlSeconds < 0 ||
    negativeTtlSeconds > 0xffffffff
  ) {
    throw new DnsPacketError(
      "negativeTtlSeconds must be an integer between 0 and 2^32-1",
    );
  }

  // Validate query header/question (also enforces QDCOUNT === 1 and ASCII labels).
  const parsed = parseDnsQuery(queryPacket);
  const queryView = new DataView(
    queryPacket.buffer,
    queryPacket.byteOffset,
    queryPacket.byteLength,
  );
  const qdcount = queryView.getUint16(4);
  const queryFlags = queryView.getUint16(2);
  const opcodeBits = queryFlags & 0x7800;

  // Walk all questions to determine the raw question-section byte range.
  let questionEnd = DNS_HEADER_LENGTH;
  for (let i = 0; i < qdcount; i += 1) {
    const { nextOffset } = decodeName(queryPacket, questionEnd);
    if (nextOffset + 4 > queryPacket.length) {
      throw new DnsPacketError("Truncated DNS question section");
    }
    questionEnd = nextOffset + 4;
  }
  const questionBytes = queryPacket.subarray(DNS_HEADER_LENGTH, questionEnd);

  // Synthetic SOA fixed fields (deterministic, no clock dependency).
  const serial = 1;
  const refresh = 3600;
  const retry = 600;
  const expire = 86400;

  const ownerName = encodeName(parsed.qname);
  const mname = encodeName("ns.vivere.invalid");
  const rname = encodeName("hostmaster.vivere.invalid");
  // SOA RDATA: MNAME + RNAME + 5 x uint32 (SERIAL, REFRESH, RETRY, EXPIRE, MINIMUM).
  const rdlength = mname.length + rname.length + 20;

  const totalLength =
    DNS_HEADER_LENGTH +
    questionBytes.length +
    ownerName.length +
    10 + // TYPE, CLASS, TTL, RDLENGTH
    rdlength;

  const response = new Uint8Array(totalLength);
  const view = new DataView(response.buffer, response.byteOffset, response.byteLength);

  // Header: QR=1, RA=1, RCODE=3, mirror ID/opcode/RD.
  const responseFlags =
    0x8000 |
    opcodeBits |
    (parsed.rd ? 0x0100 : 0) |
    0x0080 |
    DNS_RCODE_NXDOMAIN;
  view.setUint16(0, parsed.id);
  view.setUint16(2, responseFlags);
  view.setUint16(4, qdcount);
  view.setUint16(6, 0); // ANCOUNT
  view.setUint16(8, 1); // NSCOUNT (synthetic SOA)
  view.setUint16(10, 0); // ARCOUNT

  let offset = DNS_HEADER_LENGTH;
  response.set(questionBytes, offset);
  offset += questionBytes.length;

  // Authority RR: owner name, TYPE=SOA, CLASS=IN, TTL, RDLENGTH.
  response.set(ownerName, offset);
  offset += ownerName.length;
  view.setUint16(offset, DNS_TYPE_SOA);
  offset += 2;
  view.setUint16(offset, DNS_CLASS_IN);
  offset += 2;
  view.setUint32(offset, negativeTtlSeconds);
  offset += 4;
  view.setUint16(offset, rdlength);
  offset += 2;

  // SOA RDATA.
  response.set(mname, offset);
  offset += mname.length;
  response.set(rname, offset);
  offset += rname.length;
  view.setUint32(offset, serial);
  offset += 4;
  view.setUint32(offset, refresh);
  offset += 4;
  view.setUint32(offset, retry);
  offset += 4;
  view.setUint32(offset, expire);
  offset += 4;
  view.setUint32(offset, negativeTtlSeconds); // SOA MINIMUM
  offset += 4;

  return response;
}
