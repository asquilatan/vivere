/** Shared DNS wire + time helpers for Vivere tests. */

import { parseDnsQuery } from "@vivere/dns";

export function u16(value: number): number[] {
  return [(value >> 8) & 0xff, value & 0xff];
}

export function u32(value: number): number[] {
  return [
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ];
}

export function encodeName(name: string): number[] {
  const bytes: number[] = [];
  if (name.length > 0) {
    for (const label of name.split(".")) {
      bytes.push(label.length);
      for (let i = 0; i < label.length; i += 1) {
        bytes.push(label.charCodeAt(i));
      }
    }
  }
  bytes.push(0);
  return bytes;
}

/** Copy bytes into a fresh `ArrayBuffer` (Web `BodyInit` compatibility). */
export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(copy).set(bytes);
  return copy;
}

export function concat(...parts: ArrayLike<number>[]): Uint8Array {
  let total = 0;
  for (const part of parts) {
    total += part.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export interface QueryOptions {
  readonly id?: number;
  readonly flags?: number;
  readonly qtype?: number;
  readonly qclass?: number;
}

/** Build an uncompressed single-question DNS query. */
export function buildQuery(
  qname: string,
  options: QueryOptions = {},
): Uint8Array {
  const id = options.id ?? 0x1234;
  const flags = options.flags ?? 0x0100; // RD
  const qtype = options.qtype ?? 1;
  const qclass = options.qclass ?? 1;
  return concat(
    [...u16(id), ...u16(flags), ...u16(1), ...u16(0), ...u16(0), ...u16(0)],
    encodeName(qname),
    u16(qtype),
    u16(qclass),
  );
}

/** Build a valid A-record response for `queryBytes` with the given TTL. */
export function buildAResponse(
  queryBytes: Uint8Array,
  ttlSeconds: number,
): Uint8Array {
  const parsed = parseDnsQuery(queryBytes);
  const queryView = new DataView(
    queryBytes.buffer,
    queryBytes.byteOffset,
    queryBytes.byteLength,
  );
  const qdcount = queryView.getUint16(4);
  const questionBytes = queryBytes.subarray(12, parsed.questionEndOffset);
  const responseFlags = 0x8180 | (parsed.rd ? 0x0100 : 0);
  const answer = concat(
    [0xc0, 0x0c], // compression pointer to QNAME at offset 12
    u16(1), // TYPE A
    u16(1), // CLASS IN
    u32(ttlSeconds),
    u16(4),
    [93, 184, 216, 34],
  );
  return concat(
    [
      ...u16(parsed.id),
      ...u16(responseFlags),
      ...u16(qdcount),
      ...u16(1), // ANCOUNT
      ...u16(0),
      ...u16(0),
    ],
    questionBytes,
    answer,
  );
}

/** Skip an encoded DNS name (including compression pointers). */
function skipName(packet: Uint8Array, startOffset: number): number {
  let offset = startOffset;
  let nextOffset = -1;
  let jumped = false;
  while (true) {
    const length = packet[offset];
    if (length === undefined) {
      throw new Error("truncated name");
    }
    if (length === 0) {
      return jumped && nextOffset >= 0 ? nextOffset : offset + 1;
    }
    if ((length & 0xc0) === 0xc0) {
      if (!jumped) {
        nextOffset = offset + 2;
        jumped = true;
      }
      // We only need the next offset for uncompressed test packets.
      return nextOffset;
    }
    offset += 1 + length;
  }
}

export interface ParsedResourceRecord {
  readonly type: number;
  readonly class: number;
  readonly ttl: number;
  readonly rdlength: number;
  readonly minimum?: number;
}

export interface InspectedDnsResponse {
  readonly id: number;
  readonly flags: number;
  readonly rcode: number;
  readonly qdcount: number;
  readonly ancount: number;
  readonly nscount: number;
  readonly arcount: number;
  readonly answers: readonly ParsedResourceRecord[];
  readonly authorities: readonly ParsedResourceRecord[];
  readonly additionals: readonly ParsedResourceRecord[];
}

/** Inspect header/RRs/TTL/SOA-minimum of a DNS response packet. */
export function inspectDnsResponse(
  packet: Uint8Array,
): InspectedDnsResponse {
  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
  const id = view.getUint16(0);
  const flags = view.getUint16(2);
  const qdcount = view.getUint16(4);
  const ancount = view.getUint16(6);
  const nscount = view.getUint16(8);
  const arcount = view.getUint16(10);

  let offset = 12;
  for (let i = 0; i < qdcount; i += 1) {
    offset = skipName(packet, offset) + 4;
  }

  const readRecords = (count: number): ParsedResourceRecord[] => {
    const records: ParsedResourceRecord[] = [];
    for (let i = 0; i < count; i += 1) {
      const afterName = skipName(packet, offset);
      const type = view.getUint16(afterName);
      const rrClass = view.getUint16(afterName + 2);
      const ttl = view.getUint32(afterName + 4);
      const rdlength = view.getUint16(afterName + 8);
      const rdataStart = afterName + 10;
      const rdataEnd = rdataStart + rdlength;
      if (type === 6 && rdlength >= 20) {
        // SOA MINIMUM is the final 32-bit field of SOA RDATA.
        const minimum = view.getUint32(rdataEnd - 4);
        records.push({ type, class: rrClass, ttl, rdlength, minimum });
      } else {
        records.push({ type, class: rrClass, ttl, rdlength });
      }
      offset = rdataEnd;
    }
    return records;
  };

  const answers = readRecords(ancount);
  const authorities = readRecords(nscount);
  const additionals = readRecords(arcount);

  return {
    id,
    flags,
    rcode: flags & 0x0f,
    qdcount,
    ancount,
    nscount,
    arcount,
    answers,
    authorities,
    additionals,
  };
}

/** Convert an Asia/Manila wall-clock time (UTC+8, no DST) to epoch ms. */
export function manilaMs(
  year: number,
  month: number,
  day: number,
  hour = 0,
  minute = 0,
  second = 0,
  ms = 0,
): number {
  return Date.UTC(year, month - 1, day, hour - 8, minute, second, ms);
}
