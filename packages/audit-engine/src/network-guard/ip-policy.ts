import net from 'node:net'

export interface IpCheckResult {
  allowed: boolean
  normalizedIp: string
  family: 4 | 6 | 0
  reason?: string
}

function cidrMask32(prefix: number): number {
  if (prefix === 0) return 0
  return (0xffffffff << (32 - prefix)) >>> 0
}

export function ipv4ToUint32(ip: string): number {
  const parts = ip.split('.')
  if (parts.length !== 4) {
    throw new Error(`Invalid IPv4 address: ${ip}`)
  }
  let value = 0
  for (const part of parts) {
    if (!/^\d+$/.test(part)) {
      throw new Error(`Invalid IPv4 octet: ${part}`)
    }
    const num = Number(part)
    if (num < 0 || num > 255) {
      throw new Error(`IPv4 octet out of range: ${part}`)
    }
    value = ((value << 8) | num) >>> 0
  }
  return value >>> 0
}

function uint32ToIpv4(value: number): string {
  return [
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ].join('.')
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
]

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
]

const IPV4_MAPPED_PREFIX = 0x00000000000000000000ffff00000000n

function expandIpv6Segment(segment: string, rawIp: string): number[] {
  if (!segment) return []
  const tokens = segment.split(':')
  const words: number[] = []
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i] ?? ''
    if (token.includes('.')) {
      if (i !== tokens.length - 1) {
        throw new Error(`Embedded IPv4 must be last in IPv6: ${rawIp}`)
      }
      const v4 = ipv4ToUint32(token)
      words.push((v4 >>> 16) & 0xffff, v4 & 0xffff)
      continue
    }
    if (!/^[0-9a-f]{1,4}$/.test(token)) {
      throw new Error(`Invalid IPv6 group: ${token}`)
    }
    words.push(parseInt(token, 16))
  }
  return words
}

export function ipv6ToBigInt(rawIp: string): bigint {
  const zoneIdx = rawIp.indexOf('%')
  const ip = (zoneIdx >= 0 ? rawIp.slice(0, zoneIdx) : rawIp).toLowerCase()
  const parts = ip.split('::')
  if (parts.length > 2) {
    throw new Error(`Invalid IPv6 address (multiple ::): ${rawIp}`)
  }

  let words: number[]
  if (parts.length === 2) {
    const left = expandIpv6Segment(parts[0] ?? '', rawIp)
    const right = expandIpv6Segment(parts[1] ?? '', rawIp)
    const missing = 8 - (left.length + right.length)
    if (missing < 1) {
      throw new Error(`Invalid IPv6 compression: ${rawIp}`)
    }
    words = [...left, ...new Array<number>(missing).fill(0), ...right]
  } else {
    words = expandIpv6Segment(ip, rawIp)
    if (words.length !== 8) {
      throw new Error(`Invalid IPv6 group count: ${rawIp}`)
    }
  }

  let result = 0n
  for (const w of words) {
    result = (result << 16n) | BigInt(w)
  }
  return result
}

function checkIpv4Uint32(val: number): string | undefined {
  for (const range of IPV4_BLOCKED_CIDRS) {
    if (((val & range.mask) >>> 0) === range.network) {
      return range.reason
    }
  }
  return undefined
}

function inIpv6Cidr(ipVal: bigint, prefixHex: bigint, prefixLen: number): boolean {
  const shift = BigInt(128 - prefixLen)
  return (ipVal >> shift) === (prefixHex >> shift)
}

export function stripIpBracketsAndZone(raw: string): string {
  let trimmed = raw.trim()
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    trimmed = trimmed.slice(1, -1)
  }
  const zoneIdx = trimmed.indexOf('%')
  if (zoneIdx >= 0) {
    trimmed = trimmed.slice(0, zoneIdx)
  }
  return trimmed
}

function checkIpv6Address(cleaned: string): IpCheckResult {
  let val: bigint
  try {
    val = ipv6ToBigInt(cleaned)
  } catch {
    return { allowed: false, normalizedIp: cleaned, family: 0, reason: 'invalid_ip' }
  }

  if (inIpv6Cidr(val, IPV4_MAPPED_PREFIX, 96)) {
    const embeddedV4 = Number(val & 0xffffffffn) >>> 0
    const v4Reason = checkIpv4Uint32(embeddedV4)
    if (v4Reason) {
      return {
        allowed: false,
        normalizedIp: `::ffff:${uint32ToIpv4(embeddedV4)}`,
        family: 6,
        reason: `ipv4_mapped_${v4Reason}`,
      }
    }
    return { allowed: true, normalizedIp: cleaned, family: 6 }
  }

  for (const range of IPV6_BLOCKED_RANGES) {
    if (inIpv6Cidr(val, range.prefix, range.len)) {
      return { allowed: false, normalizedIp: cleaned, family: 6, reason: range.reason }
    }
  }

  return { allowed: true, normalizedIp: cleaned, family: 6 }
}

export function isPublicIp(rawIp: string): IpCheckResult {
  const cleaned = stripIpBracketsAndZone(rawIp)
  const family = net.isIP(cleaned)

  if (family === 4) {
    const reason = checkIpv4Uint32(ipv4ToUint32(cleaned))
    return reason
      ? { allowed: false, normalizedIp: cleaned, family: 4, reason }
      : { allowed: true, normalizedIp: cleaned, family: 4 }
  }

  if (family === 6) {
    return checkIpv6Address(cleaned)
  }

  return { allowed: false, normalizedIp: cleaned, family: 0, reason: 'invalid_ip' }
}
