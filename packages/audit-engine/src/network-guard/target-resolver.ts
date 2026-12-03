import dns from 'node:dns'
import type http from 'node:http'
import net from 'node:net'
import tls from 'node:tls'
import {
  type HarnessAllowlistEntry,
  type HarnessVerificationResult,
} from './harness-token.js'
import { isPublicIp, stripIpBracketsAndZone } from './ip-policy.js'

export interface DnsLookupResult {
  address: string
  family: 4 | 6
}

export type DnsLookupFn = (hostname: string) => Promise<DnsLookupResult[]>

export interface ValidationOutcome {
  allowed: boolean
  pinnedIp?: string
  family?: 4 | 6
  viaHarness?: boolean
  resolvedIp?: string
  reason?: string
}

export interface TargetResolverContext {
  dnsLookup: DnsLookupFn
  harnessResult: HarnessVerificationResult
  now?: () => number
}

export interface PinnedConnectionConfig {
  protocol: 'http:' | 'https:'
  hostname: string
  port: number
  pinnedIp: string
  pinnedFamily: 4 | 6
  connectTimeoutMs: number
  ca?: string | Buffer | Array<string | Buffer>
}

export async function defaultDnsLookup(hostname: string): Promise<DnsLookupResult[]> {
  const results = await dns.promises.lookup(hostname, { all: true, verbatim: true })
  return results.map((r) => ({
    address: r.address,
    family: r.family === 6 ? 6 : 4,
  }))
}

type HarnessLookupOutcome =
  | { status: 'active'; entry: HarnessAllowlistEntry }
  | { status: 'expired' }
  | { status: 'none' }

function lookupHarnessEntry(params: {
  harnessResult: HarnessVerificationResult
  hostname: string
  ip: string
  port: number
  nowMs: number
}): HarnessLookupOutcome {
  const { harnessResult, hostname, ip, port, nowMs } = params
  if (process.env.NODE_ENV === 'production' || !harnessResult.valid) {
    return { status: 'none' }
  }
  const lowerHost = hostname.toLowerCase()
  const cleanIp = stripIpBracketsAndZone(ip)
  const matched = harnessResult.entries.find(
    (entry) => entry.host === lowerHost && entry.ip === cleanIp && entry.port === port
  )
  if (!matched) return { status: 'none' }
  if (matched.expiresAt <= nowMs) return { status: 'expired' }
  return { status: 'active', entry: matched }
}

function validateLiteralIpTarget(hostname: string): ValidationOutcome {
  const check = isPublicIp(hostname)
  if (!check.allowed) {
    return {
      allowed: false,
      resolvedIp: check.normalizedIp,
      reason: check.reason ?? 'non_public_ip',
    }
  }
  return {
    allowed: true,
    pinnedIp: check.normalizedIp,
    family: check.family === 6 ? 6 : 4,
    viaHarness: false,
  }
}

function evaluateSingleRecord(params: {
  hostname: string
  port: number
  address: string
  ctx: TargetResolverContext
  nowMs: number
}): ValidationOutcome {
  const check = isPublicIp(params.address)
  if (check.allowed) {
    return {
      allowed: true,
      pinnedIp: check.normalizedIp,
      family: check.family === 6 ? 6 : 4,
      viaHarness: false,
    }
  }

  const harness = lookupHarnessEntry({
    harnessResult: params.ctx.harnessResult,
    hostname: params.hostname,
    ip: check.normalizedIp,
    port: params.port,
    nowMs: params.nowMs,
  })
  if (harness.status === 'active') {
    return {
      allowed: true,
      pinnedIp: harness.entry.ip,
      family: net.isIP(harness.entry.ip) === 6 ? 6 : 4,
      viaHarness: true,
    }
  }

  return {
    allowed: false,
    resolvedIp: check.normalizedIp,
    reason: harness.status === 'expired' ? 'harness_token_expired' : (check.reason ?? 'non_public_ip'),
  }
}

function evaluateDnsRecords(
  hostname: string,
  port: number,
  records: DnsLookupResult[],
  ctx: TargetResolverContext
): ValidationOutcome {
  const nowMs = (ctx.now ?? Date.now)()
  let firstAllowed: ValidationOutcome | undefined

  for (const record of records) {
    const outcome = evaluateSingleRecord({
      hostname,
      port,
      address: record.address,
      ctx,
      nowMs,
    })
    if (!outcome.allowed) {
      return outcome
    }
    if (!firstAllowed) {
      firstAllowed = outcome
    }
  }

  return firstAllowed ?? { allowed: false, reason: 'no_valid_ip' }
}

export async function resolveAndValidateTarget(
  rawHost: string,
  port: number,
  ctx: TargetResolverContext
): Promise<ValidationOutcome> {
  const hostname = stripIpBracketsAndZone(rawHost).toLowerCase()
  if (!hostname) {
    return { allowed: false, reason: 'empty_hostname' }
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { allowed: false, reason: 'invalid_port' }
  }
  if (net.isIP(hostname) !== 0) {
    return validateLiteralIpTarget(hostname)
  }

  let records: DnsLookupResult[]
  try {
    records = await ctx.dnsLookup(hostname)
  } catch {
    return { allowed: false, reason: 'dns_resolution_failed' }
  }
  if (!records || records.length === 0) {
    return { allowed: false, reason: 'dns_no_records' }
  }

  return evaluateDnsRecords(hostname, port, records, ctx)
}

export function createPinnedLookup(
  pinnedIp: string,
  pinnedFamily: 4 | 6
): NonNullable<http.RequestOptions['lookup']> {
  return (_host, opts, cb) => {
    if (opts && opts.all) {
      cb(null, [{ address: pinnedIp, family: pinnedFamily }])
      return
    }
    cb(null, pinnedIp, pinnedFamily)
  }
}

export function buildTlsConnectOptions(
  config: PinnedConnectionConfig,
  socket: net.Socket
): tls.ConnectionOptions {
  const isIpLiteral = net.isIP(config.hostname) !== 0
  return {
    socket,
    ...(isIpLiteral
      ? {
          host: config.hostname,
          checkServerIdentity: (_host: string, cert: tls.PeerCertificate) =>
            tls.checkServerIdentity(config.hostname, cert),
        }
      : { servername: config.hostname }),
    ...(config.ca !== undefined ? { ca: config.ca } : {}),
  }
}

export function createPinnedConnection(config: PinnedConnectionConfig): net.Socket {
  const tcpSocket = net.connect({
    host: config.pinnedIp,
    port: config.port,
    family: config.pinnedFamily,
  })
  const onConnectTimeout = (): void => {
    tcpSocket.destroy(new Error(`Pinned TCP connection timed out after ${config.connectTimeoutMs}ms`))
  }
  const clearConnectTimeout = (): void => {
    tcpSocket.off('timeout', onConnectTimeout)
    tcpSocket.setTimeout(0)
  }
  tcpSocket.setTimeout(config.connectTimeoutMs)
  tcpSocket.on('timeout', onConnectTimeout)
  if (config.protocol === 'https:') {
    const tlsSocket = tls.connect(buildTlsConnectOptions(config, tcpSocket))
    tlsSocket.once('secureConnect', clearConnectTimeout)
    return tlsSocket
  }
  tcpSocket.once('connect', clearConnectTimeout)
  return tcpSocket
}
