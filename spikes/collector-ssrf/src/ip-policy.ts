import crypto from 'node:crypto';
import net from 'node:net';

export interface IpCheckResult {
  allowed: boolean;
  normalizedIp: string;
  family: 4 | 6 | 0;
  reason?: string;
}

export interface HarnessAllowlistEntry {
  host: string;
  ip: string;
  port: number;
  expiresAt?: number;
}

export interface HarnessVerificationResult {
  valid: boolean;
  entries: HarnessAllowlistEntry[];
  reason?: string;
}

const IPV4_BLOCKED_CIDRS: ReadonlyArray<{ network: number; mask: number; reason: string }> = [
  { network: ipv4ToUint32('0.0.0.0'), mask: cidrMask32(8), reason: 'ipv4_unspecified' },
  { network: ipv4ToUint32('10.0.0.0'), mask: cidrMask32(8), reason: 'ipv4_rfc1918' },
  { network: ipv4ToUint32('100.64.0.0'), mask: cidrMask32(10), reason: 'ipv4_cgnat' },
  { network: ipv4ToUint32('127.0.0.0'), mask: cidrMask32(8), reason: 'ipv4_loopback' },
  { network: ipv4ToUint32('169.254.0.0'), mask: cidrMask32(16), reason: 'ipv4_link_local_metadata' },
  { network: ipv4ToUint32('172.16.0.0'), mask: cidrMask32(12), reason: 'ipv4_rfc1918' },
  { network: ipv4ToUint32('192.0.0.0'), mask: cidrMask32(24), reason: 'ipv4_ietf_protocol' },
  { network: ipv4ToUint32('192.0.2.0'), mask: cidrMask32(24), reason: 'ipv4_test_net' },
  { network: ipv4ToUint32('192.168.0.0'), mask: cidrMask32(16), reason: 'ipv4_rfc1918' },
  { network: ipv4ToUint32('198.18.0.0'), mask: cidrMask32(15), reason: 'ipv4_benchmark' },
  { network: ipv4ToUint32('198.51.100.0'), mask: cidrMask32(24), reason: 'ipv4_test_net' },
  { network: ipv4ToUint32('203.0.113.0'), mask: cidrMask32(24), reason: 'ipv4_test_net' },
  { network: ipv4ToUint32('224.0.0.0'), mask: cidrMask32(4), reason: 'ipv4_multicast' },
  { network: ipv4ToUint32('240.0.0.0'), mask: cidrMask32(4), reason: 'ipv4_reserved_broadcast' },
];

function cidrMask32(prefix: number): number {
  if (prefix === 0) return 0;
  return (0xffffffff << (32 - prefix)) >>> 0;
}

export function ipv4ToUint32(ip: string): number {
  const parts = ip.split('.');
  if (parts.length !== 4) {
    throw new Error(`Invalid IPv4 address: ${ip}`);
  }
  let value = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) {
      throw new Error(`Invalid IPv4 octet: ${part}`);
    }
    const n = Number(part);
    if (n < 0 || n > 255) {
      throw new Error(`IPv4 octet out of range: ${part}`);
    }
    value = ((value << 8) | n) >>> 0;
  }
  return value >>> 0;
}

function uint32ToIpv4(value: number): string {
  return [
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ].join('.');
}

export function ipv6ToBigInt(rawIp: string): bigint {
  const zoneIdx = rawIp.indexOf('%');
  const ip = (zoneIdx >= 0 ? rawIp.slice(0, zoneIdx) : rawIp).toLowerCase();

  const doubleColonParts = ip.split('::');
  if (doubleColonParts.length > 2) {
    throw new Error(`Invalid IPv6 address (multiple ::): ${rawIp}`);
  }

  const expandSegment = (segment: string): number[] => {
    if (!segment) return [];
    const tokens = segment.split(':');
    const words: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (token.includes('.')) {
        if (i !== tokens.length - 1) {
          throw new Error(`Embedded IPv4 must be last in IPv6: ${rawIp}`);
        }
        const v4 = ipv4ToUint32(token);
        words.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(token)) {
          throw new Error(`Invalid IPv6 group: ${token}`);
        }
        words.push(parseInt(token, 16));
      }
    }
    return words;
  };

  let words: number[];
  if (doubleColonParts.length === 2) {
    const left = expandSegment(doubleColonParts[0]);
    const right = expandSegment(doubleColonParts[1]);
    const missing = 8 - (left.length + right.length);
    if (missing < 1) {
      throw new Error(`Invalid IPv6 compression: ${rawIp}`);
    }
    words = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    words = expandSegment(ip);
    if (words.length !== 8) {
      throw new Error(`Invalid IPv6 group count: ${rawIp}`);
    }
  }

  let result = 0n;
  for (const w of words) {
    result = (result << 16n) | BigInt(w);
  }
  return result;
}

function checkIpv4Uint32(val: number): string | undefined {
  for (const range of IPV4_BLOCKED_CIDRS) {
    if (((val & range.mask) >>> 0) === range.network) {
      return range.reason;
    }
  }
  return undefined;
}

function inIpv6Cidr(ipVal: bigint, prefixHex: bigint, prefixLen: number): boolean {
  const shift = BigInt(128 - prefixLen);
  return (ipVal >> shift) === (prefixHex >> shift);
}

const IPV6_BLOCKED_RANGES: ReadonlyArray<{ prefix: bigint; len: number; reason: string }> = [
  { prefix: 0n, len: 128, reason: 'ipv6_unspecified' },
  { prefix: 1n, len: 128, reason: 'ipv6_loopback' },
  { prefix: 0n, len: 96, reason: 'ipv6_ipv4_compatible' },
  { prefix: 0x0064ff9b000000000000000000000000n, len: 96, reason: 'ipv6_nat64' },
  { prefix: 0x0064ff9b000100000000000000000000n, len: 48, reason: 'ipv6_nat64_local' },
  { prefix: 0x01000000000000000000000000000000n, len: 64, reason: 'ipv6_discard' },
  { prefix: 0x20010000000000000000000000000000n, len: 32, reason: 'ipv6_teredo' },
  { prefix: 0x20010db8000000000000000000000000n, len: 32, reason: 'ipv6_documentation' },
  { prefix: 0x20020000000000000000000000000000n, len: 16, reason: 'ipv6_6to4' },
  { prefix: 0xfc000000000000000000000000000000n, len: 7, reason: 'ipv6_unique_local' },
  { prefix: 0xfe800000000000000000000000000000n, len: 10, reason: 'ipv6_link_local' },
  { prefix: 0xfec00000000000000000000000000000n, len: 10, reason: 'ipv6_site_local' },
  { prefix: 0xff000000000000000000000000000000n, len: 8, reason: 'ipv6_multicast' },
];

const IPV4_MAPPED_PREFIX = 0x00000000000000000000ffff00000000n;

export function stripIpBracketsAndZone(raw: string): string {
  let s = raw.trim();
  if (s.startsWith('[') && s.endsWith(']')) {
    s = s.slice(1, -1);
  }
  const zoneIdx = s.indexOf('%');
  if (zoneIdx >= 0) {
    s = s.slice(0, zoneIdx);
  }
  return s;
}

export function isPublicIp(rawIp: string): IpCheckResult {
  const cleaned = stripIpBracketsAndZone(rawIp);
  const family = net.isIP(cleaned);

  if (family === 4) {
    const val = ipv4ToUint32(cleaned);
    const reason = checkIpv4Uint32(val);
    if (reason) {
      return { allowed: false, normalizedIp: cleaned, family: 4, reason };
    }
    return { allowed: true, normalizedIp: cleaned, family: 4 };
  }

  if (family === 6) {
    let val: bigint;
    try {
      val = ipv6ToBigInt(cleaned);
    } catch {
      return { allowed: false, normalizedIp: cleaned, family: 0, reason: 'invalid_ip' };
    }

    // Check IPv4-mapped IPv6 (::ffff:0:0/96)
    if (inIpv6Cidr(val, IPV4_MAPPED_PREFIX, 96)) {
      const embeddedV4 = Number(val & 0xffffffffn) >>> 0;
      const v4Reason = checkIpv4Uint32(embeddedV4);
      if (v4Reason) {
        return {
          allowed: false,
          normalizedIp: `::ffff:${uint32ToIpv4(embeddedV4)}`,
          family: 6,
          reason: `ipv4_mapped_${v4Reason}`,
        };
      }
      // Also allow public IPv4-mapped only if explicitly desired; safer to treat public IPv4-mapped as allowed
      return { allowed: true, normalizedIp: cleaned, family: 6 };
    }

    for (const range of IPV6_BLOCKED_RANGES) {
      if (inIpv6Cidr(val, range.prefix, range.len)) {
        return { allowed: false, normalizedIp: cleaned, family: 6, reason: range.reason };
      }
    }

    return { allowed: true, normalizedIp: cleaned, family: 6 };
  }

  return { allowed: false, normalizedIp: cleaned, family: 0, reason: 'invalid_ip' };
}

export function signHarnessAllowlistToken(
  entries: HarnessAllowlistEntry[],
  secret: string,
): string {
  if (!secret || secret.length < 8) {
    throw new Error('Harness HMAC secret must be at least 8 characters');
  }
  const normalized = entries.map((e) => ({
    host: e.host.toLowerCase().trim(),
    ip: stripIpBracketsAndZone(e.ip),
    port: e.port,
    ...(e.expiresAt !== undefined ? { expiresAt: e.expiresAt } : {}),
  }));
  const payloadB64 = Buffer.from(JSON.stringify(normalized), 'utf8').toString('base64url');
  const sigB64 = crypto
    .createHmac('sha256', secret)
    .update(payloadB64)
    .digest('base64url');
  return `${payloadB64}.${sigB64}`;
}

export function verifyHarnessAllowlistToken(
  token: string | undefined,
  secret: string | undefined,
  nowMs: number = Date.now(),
): HarnessVerificationResult {
  if (!token) {
    return { valid: false, entries: [], reason: 'missing_token' };
  }
  if (!secret || secret.length < 8) {
    return { valid: false, entries: [], reason: 'missing_or_weak_secret' };
  }

  const parts = token.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return { valid: false, entries: [], reason: 'malformed_token' };
  }

  const [payloadB64, providedSigB64] = parts;
  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(payloadB64)
    .digest();

  let providedSig: Buffer;
  try {
    providedSig = Buffer.from(providedSigB64, 'base64url');
  } catch {
    return { valid: false, entries: [], reason: 'invalid_signature_encoding' };
  }

  if (providedSig.length !== expectedSig.length || !crypto.timingSafeEqual(providedSig, expectedSig)) {
    return { valid: false, entries: [], reason: 'invalid_signature' };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, entries: [], reason: 'invalid_payload_json' };
  }

  if (!Array.isArray(parsed)) {
    return { valid: false, entries: [], reason: 'invalid_payload_shape' };
  }

  const validEntries: HarnessAllowlistEntry[] = [];
  for (const item of parsed) {
    if (
      typeof item !== 'object' ||
      item === null ||
      typeof (item as Record<string, unknown>).host !== 'string' ||
      typeof (item as Record<string, unknown>).ip !== 'string' ||
      typeof (item as Record<string, unknown>).port !== 'number'
    ) {
      return { valid: false, entries: [], reason: 'invalid_entry_schema' };
    }
    const entry = item as HarnessAllowlistEntry;
    if (entry.expiresAt !== undefined) {
      if (typeof entry.expiresAt !== 'number' || entry.expiresAt < nowMs) {
        return { valid: false, entries: [], reason: 'token_expired' };
      }
    }
    if (!Number.isInteger(entry.port) || entry.port < 1 || entry.port > 65535) {
      return { valid: false, entries: [], reason: 'invalid_entry_port' };
    }
    const cleanIp = stripIpBracketsAndZone(entry.ip);
    if (net.isIP(cleanIp) === 0) {
      return { valid: false, entries: [], reason: 'invalid_entry_ip' };
    }
    validEntries.push({
      host: entry.host.toLowerCase().trim(),
      ip: cleanIp,
      port: entry.port,
      ...(entry.expiresAt !== undefined ? { expiresAt: entry.expiresAt } : {}),
    });
  }

  return { valid: true, entries: validEntries };
}
