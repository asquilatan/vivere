import { describe, expect, it } from "vitest";

import {
  DnsPacketError,
  buildNxdomainResponse,
  decodeBase64Url,
  encodeBase64Url,
  parseDnsQuery,
  rewritePositiveTtl,
} from "@vivere/dns";

/** Encode an uncompressed DNS name for test packet construction. */
function encodeName(name: string): number[] {
  const bytes: number[] = [];
  for (const label of name.split(".")) {
    bytes.push(label.length);
    for (let i = 0; i < label.length; i += 1) {
      bytes.push(label.charCodeAt(i));
    }
  }
  bytes.push(0);
  return bytes;
}

function concat(...parts: ArrayLike<number>[]): Uint8Array {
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

function u16(value: number): number[] {
  return [(value >> 8) & 0xff, value & 0xff];
}

function u32(value: number): number[] {
  return [
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ];
}

interface QueryOptions {
  id?: number;
  flags?: number;
  qname: string;
  qtype?: number;
  qclass?: number;
}

function buildQuery(options: QueryOptions): Uint8Array {
  const id = options.id ?? 0x1234;
  const flags = options.flags ?? 0x0100; // RD set by default
  const qtype = options.qtype ?? 1;
  const qclass = options.qclass ?? 1;
  return concat(
    [
      ...u16(id),
      ...u16(flags),
      ...u16(1), // QDCOUNT
      ...u16(0),
      ...u16(0),
      ...u16(0),
    ],
    encodeName(options.qname),
    u16(qtype),
    u16(qclass),
  );
}

/** Read an uncompressed name from `offset`, returning name and next offset. */
function readSimpleName(
  packet: Uint8Array,
  start: number,
): { name: string; next: number } {
  let offset = start;
  const labels: string[] = [];
  while (true) {
    const len = packet[offset]!;
    offset += 1;
    if (len === 0) break;
    let label = "";
    for (let i = 0; i < len; i += 1) {
      label += String.fromCharCode(packet[offset + i]!);
    }
    labels.push(label);
    offset += len;
  }
  return { name: labels.join("."), next: offset };
}

describe("base64url", () => {
  it("round-trips arbitrary byte arrays and matches known vectors", () => {
    const cases: Uint8Array[] = [
      new Uint8Array([]),
      new Uint8Array([0x00]),
      new Uint8Array([0xff]),
      new Uint8Array([0x66, 0x6f]),
      new Uint8Array([0x66, 0x6f, 0x6f]),
      new Uint8Array([0x66, 0x6f, 0x6f, 0x62]),
      new Uint8Array([0xfb, 0xff, 0xfe]),
      new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
    ];
    for (const bytes of cases) {
      const encoded = encodeBase64Url(bytes);
      expect(encoded).not.toContain("=");
      expect(encoded).not.toMatch(/[+/]/);
      expect(Array.from(decodeBase64Url(encoded))).toEqual(Array.from(bytes));
    }
    expect(encodeBase64Url(new Uint8Array([0x66]))).toBe("Zg");
    expect(encodeBase64Url(new Uint8Array([0x66, 0x6f]))).toBe("Zm8");
    expect(encodeBase64Url(new Uint8Array([0x66, 0x6f, 0x6f]))).toBe("Zm9v");
    expect(encodeBase64Url(new Uint8Array([0xfb, 0xff]))).toBe("-_8");
  });

  it("rejects invalid characters, padding, and invalid lengths", () => {
    for (const bad of ["Zm9v+", "Zm9v/", "Zm9v=", "Zm 9v", "Zm9v\n", "!!!", "A"]) {
      expect(() => decodeBase64Url(bad), bad).toThrow(DnsPacketError);
    }
    expect(() => decodeBase64Url("AAAAA")).toThrow(DnsPacketError);
  });

  it("rejects non-canonical trailing bits", () => {
    // "AB" decodes to byte 0 but has non-zero unused low bits.
    expect(() => decodeBase64Url("AB")).toThrow(DnsPacketError);
    // "AAA" has non-zero unused bits in the final 2-bit remainder.
    expect(() => decodeBase64Url("AAB")).toThrow(DnsPacketError);
    // Canonical all-zero encodings remain valid.
    expect(Array.from(decodeBase64Url("AA"))).toEqual([0]);
    expect(Array.from(decodeBase64Url("AAA"))).toEqual([0, 0]);
  });
});

describe("parseDnsQuery", () => {
  it("parses a standard A query", () => {
    const packet = buildQuery({ id: 0xabcd, qname: "x.com", qtype: 1 });
    const parsed = parseDnsQuery(packet);
    expect(parsed.id).toBe(0xabcd);
    expect(parsed.qname).toBe("x.com");
    expect(parsed.qtype).toBe(1);
    expect(parsed.qclass).toBe(1);
    expect(parsed.rd).toBe(true);
    // 12 header + (1+1 + 1+3 + 1) name bytes + 4 qtype/qclass = 23
    const expectedEnd = 12 + encodeName("x.com").length + 4;
    expect(parsed.questionEndOffset).toBe(expectedEnd);
    expect(expectedEnd).toBe(packet.length);
  });

  it("parses AAAA, HTTPS/SVCB type 65, and arbitrary class", () => {
    const aaaa = parseDnsQuery(
      buildQuery({ qname: "api.reddit.com", qtype: 28 }),
    );
    expect(aaaa.qname).toBe("api.reddit.com");
    expect(aaaa.qtype).toBe(28);
    expect(aaaa.qclass).toBe(1);

    const https = parseDnsQuery(
      buildQuery({ qname: "x.com", qtype: 65, qclass: 1 }),
    );
    expect(https.qtype).toBe(65);

    const customClass = parseDnsQuery(
      buildQuery({ qname: "x.com", qtype: 1, qclass: 3 }),
    );
    expect(customClass.qclass).toBe(3);
  });

  it("normalizes uppercase QNAME to lowercase without trailing dot", () => {
    const parsed = parseDnsQuery(buildQuery({ qname: "API.X.COM" }));
    expect(parsed.qname).toBe("api.x.com");
  });

  it("captures RD=false and transaction IDs", () => {
    const parsed = parseDnsQuery(
      buildQuery({ id: 0x0001, flags: 0x0000, qname: "reddit.com" }),
    );
    expect(parsed.id).toBe(1);
    expect(parsed.rd).toBe(false);
  });

  it("parses a root QNAME", () => {
    const packet = concat(
      [...u16(7), ...u16(0x0100), ...u16(1), ...u16(0), ...u16(0), ...u16(0)],
      [0],
      [...u16(2), ...u16(1)],
    );
    const parsed = parseDnsQuery(packet);
    expect(parsed.qname).toBe("");
    expect(parsed.qtype).toBe(2);
  });

  it("rejects truncated and malformed packets with DnsPacketError", () => {
    const valid = buildQuery({ qname: "x.com" });
    expect(() => parseDnsQuery(new Uint8Array(0))).toThrow(DnsPacketError);
    expect(() => parseDnsQuery(valid.slice(0, 11))).toThrow(DnsPacketError);
    // Truncated question section (missing QCLASS).
    expect(() => parseDnsQuery(valid.slice(0, valid.length - 1))).toThrow(
      DnsPacketError,
    );
    // Truncated label data.
    expect(() =>
      parseDnsQuery(
        concat(
          [...u16(1), ...u16(0x0100), ...u16(1), ...u16(0), ...u16(0), ...u16(0)],
          [10, 0x61, 0x62],
        ),
      ),
    ).toThrow(DnsPacketError);
  });

  it("rejects responses (QR=1) and queries with QDCOUNT=0", () => {
    const responseFlags = buildQuery({ qname: "x.com", flags: 0x8100 });
    expect(() => parseDnsQuery(responseFlags)).toThrow(DnsPacketError);

    const noQuestion = concat(
      [...u16(1), ...u16(0x0100), ...u16(0), ...u16(0), ...u16(0), ...u16(0)],
    );
    expect(() => parseDnsQuery(noQuestion)).toThrow(DnsPacketError);
  });

  it("rejects multi-question queries (QDCOUNT !== 1)", () => {
    const multiQuestion = concat(
      [...u16(1), ...u16(0x0100), ...u16(2), ...u16(0), ...u16(0), ...u16(0)],
      encodeName("x.com"),
      u16(1),
      u16(1),
      encodeName("reddit.com"),
      u16(28),
      u16(1),
    );
    expect(() => parseDnsQuery(multiQuestion)).toThrow(DnsPacketError);
    expect(() => buildNxdomainResponse(multiQuestion, 45)).toThrow(
      DnsPacketError,
    );

    const threeQuestions = concat(
      [...u16(1), ...u16(0x0100), ...u16(3), ...u16(0), ...u16(0), ...u16(0)],
      encodeName("x.com"),
      u16(1),
      u16(1),
      encodeName("a.x.com"),
      u16(1),
      u16(1),
      encodeName("b.x.com"),
      u16(1),
      u16(1),
    );
    expect(() => parseDnsQuery(threeQuestions)).toThrow(DnsPacketError);
  });

  it("rejects non-ASCII, control, and whitespace label bytes", () => {
    const header = [
      ...u16(1),
      ...u16(0x0100),
      ...u16(1),
      ...u16(0),
      ...u16(0),
      ...u16(0),
    ];
    for (const badLabelBytes of [
      [4, 0x63, 0x61, 0x66, 0xe9], // "café" with raw 0xE9 non-ASCII byte
      [3, 0x61, 0x00, 0x62], // embedded NUL control byte
      [3, 0x61, 0x20, 0x62], // embedded space byte
      [6, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85], // high-bit bytes
    ]) {
      const packet = concat(
        header,
        badLabelBytes,
        [0], // root terminator after single weird label
        u16(1),
        u16(1),
      );
      expect(() => parseDnsQuery(packet)).toThrow(DnsPacketError);
      expect(() => buildNxdomainResponse(packet, 45)).toThrow(DnsPacketError);
    }
  });

  it("rejects compression pointer loops and out-of-bounds pointers", () => {
    const header = [
      ...u16(1),
      ...u16(0x0100),
      ...u16(1),
      ...u16(0),
      ...u16(0),
      ...u16(0),
    ];
    // Pointer at offset 12 pointing to itself (0xC00C).
    const selfLoop = concat(header, [0xc0, 0x0c], [...u16(1), ...u16(1)]);
    expect(() => parseDnsQuery(selfLoop)).toThrow(DnsPacketError);

    // Pointer beyond packet length.
    const outOfBounds = concat(header, [0xc0, 0xff], [...u16(1), ...u16(1)]);
    expect(() => parseDnsQuery(outOfBounds)).toThrow(DnsPacketError);

    // Reserved label type bits (0x40).
    const reserved = concat(header, [0x40, 0x00], [...u16(1), ...u16(1)]);
    expect(() => parseDnsQuery(reserved)).toThrow(DnsPacketError);
  });
});

describe("rewritePositiveTtl", () => {
  /**
   * Build a response based on a `qtype` question with a compressed-owner
   * answer RR. Answer NAME is a pointer to offset 12 (the question QNAME).
   */
  function buildResponseWithAnswer(
    qname: string,
    qtype: number,
    answerTtl: number,
    answerType = 1,
    rdata: number[] = [1, 2, 3, 4],
  ): Uint8Array {
    const question = concat(encodeName(qname), u16(qtype), u16(1));
    const answer = concat(
      [0xc0, 0x0c], // compression pointer to QNAME at offset 12
      u16(answerType),
      u16(1), // IN
      u32(answerTtl),
      u16(rdata.length),
      rdata,
    );
    return concat(
      [
        ...u16(0xbeef), // ID
        ...u16(0x8180), // QR=1 RD=1 RA=1
        ...u16(1), // QDCOUNT
        ...u16(1), // ANCOUNT
        ...u16(0),
        ...u16(0),
      ],
      question,
      answer,
    );
  }

  it("caps high positive TTLs to maxTtlSeconds", () => {
    const input = buildResponseWithAnswer("x.com", 1, 3600);
    const output = rewritePositiveTtl(input, 60);
    // Answer TTL offset: header 12 + question (encoded x.com=7 + 4 = 11)
    // + compression pointer 2 + type2 + class2 = 29.
    const view = new DataView(output.buffer, output.byteOffset, output.byteLength);
    expect(view.getUint32(12 + 7 + 4 + 2 + 2 + 2)).toBe(60);
    expect(output.length).toBe(input.length);
  });

  it("preserves TTLs lower than the cap", () => {
    const input = buildResponseWithAnswer("x.com", 1, 30);
    const output = rewritePositiveTtl(input, 60);
    const view = new DataView(output.buffer, output.byteOffset, output.byteLength);
    expect(view.getUint32(12 + 7 + 4 + 2 + 2 + 2)).toBe(30);
  });

  it("caps TTL on type 65 (HTTPS/SVCB) answers while preserving RDATA", () => {
    const rdata = [0x00, 0x01, 0x00, 0x03, 0x02, 0x68, 0x32]; // arbitrary HTTPS RDATA
    const input = buildResponseWithAnswer("x.com", 65, 300, 65, rdata);
    const output = rewritePositiveTtl(input, 60);
    const questionLen = encodeName("x.com").length + 4;
    const ttlOffset = 12 + questionLen + 2 + 2 + 2;
    const view = new DataView(output.buffer, output.byteOffset, output.byteLength);
    expect(view.getUint32(ttlOffset)).toBe(60);
    expect(Array.from(output.slice(output.length - rdata.length))).toEqual(rdata);
  });

  it("does not mutate the input packet", () => {
    const input = buildResponseWithAnswer("x.com", 1, 3600);
    const snapshot = input.slice();
    const output = rewritePositiveTtl(input, 60);
    expect(Array.from(input)).toEqual(Array.from(snapshot));
    expect(output).not.toBe(input);
    const inView = new DataView(input.buffer, input.byteOffset, input.byteLength);
    expect(inView.getUint32(12 + 7 + 4 + 2 + 2 + 2)).toBe(3600);
  });

  it("walks multiple answer/authority/additional RRs with compressed names", () => {
    const question = concat(encodeName("x.com"), u16(1), u16(1));
    // Answer 1: A with pointer to offset 12.
    const answer1 = concat(
      [0xc0, 0x0c],
      u16(1),
      u16(1),
      u32(3600),
      u16(4),
      [1, 2, 3, 4],
    );
    // Answer 2: CNAME whose RDATA contains a compressed name.
    const answer2 = concat(
      [0xc0, 0x0c],
      u16(5),
      u16(1),
      u32(86400),
      u16(2),
      [0xc0, 0x0c],
    );
    // Authority NS RR with a fresh (uncompressed) owner name.
    const authorityRdata = encodeName("ns.x.com");
    const authority = concat(
      encodeName("x.com"),
      u16(2),
      u16(1),
      u32(900),
      u16(authorityRdata.length),
      authorityRdata,
    );
    // Additional A RR.
    const additional = concat(
      encodeName("ns.x.com"),
      u16(1),
      u16(1),
      u32(7200),
      u16(4),
      [5, 6, 7, 8],
    );
    const packet = concat(
      [
        ...u16(0x4242),
        ...u16(0x8180),
        ...u16(1),
        ...u16(2),
        ...u16(1),
        ...u16(1),
      ],
      question,
      answer1,
      answer2,
      authority,
      additional,
    );

    const output = rewritePositiveTtl(packet, 60);
    const view = new DataView(output.buffer, output.byteOffset, output.byteLength);
    const base = 12 + question.length;
    // answer1 TTL at base + 2 + 2 + 2 = base + 6
    expect(view.getUint32(base + 6)).toBe(60);
    // answer2 starts at base + answer1.length; TTL offset +6
    const answer2Start = base + answer1.length;
    expect(view.getUint32(answer2Start + 6)).toBe(60);
    // authority starts after answers; TTL offset = ownerName.length + 2 + 2
    const authorityStart = answer2Start + answer2.length;
    expect(view.getUint32(authorityStart + encodeName("x.com").length + 4)).toBe(
      60,
    );
    // additional starts after authority; TTL offset similarly
    const additionalStart = authorityStart + authority.length;
    expect(
      view.getUint32(additionalStart + encodeName("ns.x.com").length + 4),
    ).toBe(60);
  });

  it("leaves OPT (type 41) EDNS0 records completely untouched", () => {
    const question = concat(encodeName("x.com"), u16(1), u16(1));
    const answer = concat(
      [0xc0, 0x0c],
      u16(1),
      u16(1),
      u32(3600),
      u16(4),
      [1, 2, 3, 4],
    );
    // OPT pseudo-RR: root owner, TYPE=41, CLASS=4096 (UDP size),
    // TTL field = extended RCODE(0) | version(0) | DO flag (0x8000) | Z.
    const optTtlField = 0x00008000;
    const opt = concat(
      [0x00], // root name
      u16(41),
      u16(4096),
      u32(optTtlField),
      u16(0), // empty RDATA
    );
    const packet = concat(
      [
        ...u16(0x7777),
        ...u16(0x8180),
        ...u16(1),
        ...u16(1),
        ...u16(0),
        ...u16(1), // ARCOUNT = 1
      ],
      question,
      answer,
      opt,
    );

    const output = rewritePositiveTtl(packet, 60);
    const view = new DataView(output.buffer, output.byteOffset, output.byteLength);
    const base = 12 + question.length;
    // Answer TTL capped.
    expect(view.getUint32(base + 6)).toBe(60);
    // OPT TTL field untouched (still has DO bit, not capped to 60).
    const optStart = base + answer.length;
    expect(view.getUint16(optStart + 1)).toBe(41);
    expect(view.getUint32(optStart + 5)).toBe(optTtlField);
    expect(Array.from(output.slice(optStart))).toEqual(Array.from(opt));
  });

  it("throws DnsPacketError on truncated responses", () => {
    const valid = buildResponseWithAnswer("x.com", 1, 3600);
    expect(() => rewritePositiveTtl(new Uint8Array(5), 60)).toThrow(
      DnsPacketError,
    );
    expect(() => rewritePositiveTtl(valid.slice(0, valid.length - 2), 60)).toThrow(
      DnsPacketError,
    );
    // Invalid compression pointer loop in an answer owner name.
    const header = [
      ...u16(1),
      ...u16(0x8180),
      ...u16(0),
      ...u16(1),
      ...u16(0),
      ...u16(0),
    ];
    const loop = concat(
      header,
      [0xc0, 0x0c],
      u16(1),
      u16(1),
      u32(300),
      u16(4),
      [1, 2, 3, 4],
    );
    expect(() => rewritePositiveTtl(loop, 60)).toThrow(DnsPacketError);
  });
});

interface ParsedSoaResponse {
  id: number;
  flags: number;
  qdcount: number;
  ancount: number;
  nscount: number;
  arcount: number;
  questionBytes: Uint8Array;
  owner: string;
  type: number;
  classValue: number;
  ttl: number;
  mname: string;
  rname: string;
  serial: number;
  refresh: number;
  retry: number;
  expire: number;
  minimum: number;
}

function parseSoaResponse(response: Uint8Array, questionEnd: number): ParsedSoaResponse {
  const view = new DataView(response.buffer, response.byteOffset, response.byteLength);
  const header = {
    id: view.getUint16(0),
    flags: view.getUint16(2),
    qdcount: view.getUint16(4),
    ancount: view.getUint16(6),
    nscount: view.getUint16(8),
    arcount: view.getUint16(10),
    questionBytes: response.slice(12, questionEnd),
  };
  let offset = questionEnd;
  const owner = readSimpleName(response, offset);
  offset = owner.next;
  const type = view.getUint16(offset);
  offset += 2;
  const classValue = view.getUint16(offset);
  offset += 2;
  const ttl = view.getUint32(offset);
  offset += 4;
  const rdlength = view.getUint16(offset);
  offset += 2;
  const rdataStart = offset;
  const mname = readSimpleName(response, offset);
  offset = mname.next;
  const rname = readSimpleName(response, offset);
  offset = rname.next;
  const serial = view.getUint32(offset);
  offset += 4;
  const refresh = view.getUint32(offset);
  offset += 4;
  const retry = view.getUint32(offset);
  offset += 4;
  const expire = view.getUint32(offset);
  offset += 4;
  const minimum = view.getUint32(offset);
  offset += 4;
  expect(offset - rdataStart).toBe(rdlength);
  expect(offset).toBe(response.length);
  return {
    ...header,
    owner: owner.name,
    type,
    classValue,
    ttl,
    mname: mname.name,
    rname: rname.name,
    serial,
    refresh,
    retry,
    expire,
    minimum,
  };
}

describe("buildNxdomainResponse", () => {
  function expectNxdomainFor(qname: string, qtype: number, id: number, rd: boolean): void {
    const query = buildQuery({
      id,
      flags: rd ? 0x0100 : 0x0000,
      qname,
      qtype,
    });
    const queryEnd = parseDnsQuery(query).questionEndOffset;
    const response = buildNxdomainResponse(query, 45);
    const parsed = parseSoaResponse(response, queryEnd);

    expect(parsed.id).toBe(id);
    // QR=1, RA=1, RCODE=3, RD mirrored, opcode 0.
    expect(parsed.flags & 0x8000).toBe(0x8000);
    expect(parsed.flags & 0x0080).toBe(0x0080);
    expect(parsed.flags & 0x000f).toBe(3);
    expect((parsed.flags & 0x0100) !== 0).toBe(rd);
    expect(parsed.flags & 0x7800).toBe(0);
    // Counts: QD=1, AN=0, NS=1, AR=0.
    expect(parsed.qdcount).toBe(1);
    expect(parsed.ancount).toBe(0);
    expect(parsed.nscount).toBe(1);
    expect(parsed.arcount).toBe(0);
    // Raw question section mirrors the query bytes exactly.
    expect(Array.from(parsed.questionBytes)).toEqual(
      Array.from(query.slice(12, queryEnd)),
    );
    // Synthetic Authority SOA.
    expect(parsed.owner).toBe(qname.toLowerCase());
    expect(parsed.type).toBe(6);
    expect(parsed.classValue).toBe(1);
    expect(parsed.ttl).toBe(45);
    expect(parsed.minimum).toBe(45);
    expect(parsed.mname).toBe("ns.vivere.invalid");
    expect(parsed.rname).toBe("hostmaster.vivere.invalid");
  }

  it("builds valid NXDOMAIN for A queries", () => {
    expectNxdomainFor("x.com", 1, 0x1111, true);
  });

  it("builds valid NXDOMAIN for AAAA queries", () => {
    expectNxdomainFor("api.reddit.com", 28, 0x2222, true);
  });

  it("builds valid NXDOMAIN for HTTPS/SVCB type 65 queries", () => {
    expectNxdomainFor("x.com", 65, 0x3333, true);
  });

  it("mirrors RD=false without forcing it", () => {
    expectNxdomainFor("reddit.com", 1, 0x4444, false);
  });

  it("respects the configured negative TTL in both TTL and MINIMUM", () => {
    const query = buildQuery({ qname: "x.com", qtype: 1 });
    const queryEnd = parseDnsQuery(query).questionEndOffset;
    const response = buildNxdomainResponse(query, 30);
    const parsed = parseSoaResponse(response, queryEnd);
    expect(parsed.ttl).toBe(30);
    expect(parsed.minimum).toBe(30);
  });

  it("throws DnsPacketError on malformed queries", () => {
    expect(() => buildNxdomainResponse(new Uint8Array(4), 45)).toThrow(
      DnsPacketError,
    );
    const response = buildQuery({ qname: "x.com", flags: 0x8100 });
    expect(() => buildNxdomainResponse(response, 45)).toThrow(DnsPacketError);
    expect(() =>
      buildNxdomainResponse(buildQuery({ qname: "x.com" }), -1),
    ).toThrow(DnsPacketError);
    expect(() =>
      buildNxdomainResponse(buildQuery({ qname: "x.com" }), 1.5),
    ).toThrow(DnsPacketError);
  });
});
