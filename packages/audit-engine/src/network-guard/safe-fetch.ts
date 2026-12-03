import http from 'node:http'
import https from 'node:https'
import { verifyHarnessAllowlistToken } from './harness-token.js'
import { stripIpBracketsAndZone } from './ip-policy.js'
import {
  createPinnedConnection,
  createPinnedLookup,
  defaultDnsLookup,
  type DnsLookupFn,
  resolveAndValidateTarget,
  type TargetResolverContext,
} from './target-resolver.js'

const DEFAULT_TIMEOUT_MS = 10_000
const MAX_TIMEOUT_MS = 30_000
const DEFAULT_MAX_REDIRECTS = 5
const MAX_ALLOWED_REDIRECTS = 10
const DEFAULT_MAX_BODY_BYTES = 1024 * 1024
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308])

export class SsrfBlockedError extends Error {
  readonly code = 'SSRF_BLOCKED'
  readonly reason: string
  readonly url: string
  readonly host?: string
  readonly resolvedIp?: string

  constructor(
    reason: string,
    url: string,
    details: { host?: string; resolvedIp?: string } = {}
  ) {
    super(`SSRF blocked (${reason}) for ${url}`)
    this.name = 'SsrfBlockedError'
    this.reason = reason
    this.url = url
    this.host = details.host
    this.resolvedIp = details.resolvedIp
  }
}

export interface SafeFetchOptions {
  method?: 'GET' | 'HEAD'
  headers?: Record<string, string>
  timeoutMs?: number
  maxRedirects?: number
  maxBodyBytes?: number
  dnsLookup?: DnsLookupFn
  harnessToken?: string
  harnessSecret?: string
  resolverContext?: TargetResolverContext
  ca?: string | Buffer | Array<string | Buffer>
}

export interface SafeFetchResponse {
  url: string
  finalUrl: string
  status: number
  headers: Record<string, string>
  body: string
  pinnedIp: string
  redirectCount: number
}

interface SingleHopResult {
  status: number
  headers: Record<string, string>
  body: string
  pinnedIp: string
  location?: string
}

function clampBound(value: number | undefined, fallback: number, min: number, max: number): number {
  if (value === undefined || !Number.isFinite(value)) return fallback
  return Math.min(max, Math.max(min, Math.floor(value)))
}

function normalizeResponseHeaders(raw: http.IncomingHttpHeaders): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [key, val] of Object.entries(raw)) {
    if (val === undefined) continue
    out[key.toLowerCase()] = Array.isArray(val) ? val.join(', ') : val
  }
  return out
}

function parseValidatedHttpUrl(rawUrl: string): URL {
  let parsed: URL
  try {
    parsed = new URL(rawUrl)
  } catch {
    throw new SsrfBlockedError('invalid_url', rawUrl)
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new SsrfBlockedError(`disallowed_scheme:${parsed.protocol}`, rawUrl, {
      host: parsed.hostname,
    })
  }
  return parsed
}

function readBoundedBody(
  res: http.IncomingMessage,
  maxBodyBytes: number,
  onDone: (err: Error | null, body?: string) => void
): void {
  const chunks: Buffer[] = []
  let totalBytes = 0
  let settled = false

  const finish = (err: Error | null, body?: string): void => {
    if (settled) return
    settled = true
    onDone(err, body)
  }

  res.on('data', (chunk: Buffer) => {
    totalBytes += chunk.length
    if (totalBytes > maxBodyBytes) {
      res.destroy()
      finish(new Error(`Response body exceeded ${maxBodyBytes} byte limit`))
      return
    }
    chunks.push(chunk)
  })
  res.on('end', () => finish(null, Buffer.concat(chunks).toString('utf8')))
  res.on('close', () => {
    if (!settled && !res.complete) {
      finish(new Error('Response stream closed prematurely before completion'))
    }
  })
  res.on('error', (err) => finish(err))
}

function stripSensitiveRedirectHeaders(headers: Record<string, string>): Record<string, string> {
  const filtered: Record<string, string> = {}
  for (const [key, value] of Object.entries(headers)) {
    const lower = key.toLowerCase()
    if (lower !== 'authorization' && lower !== 'cookie') {
      filtered[key] = value
    }
  }
  return filtered
}

function handlePinnedResponse(params: {
  res: http.IncomingMessage
  pinnedIp: string
  maxBodyBytes: number
  onResolve: (result: SingleHopResult) => void
  onReject: (err: Error) => void
}): void {
  const { res, pinnedIp, maxBodyBytes, onResolve, onReject } = params
  const status = res.statusCode ?? 0
  const normalizedHeaders = normalizeResponseHeaders(res.headers)
  const location = typeof res.headers.location === 'string' ? res.headers.location : undefined
  if (REDIRECT_STATUSES.has(status) && location) {
    res.destroy()
    onResolve({ status, headers: normalizedHeaders, body: '', pinnedIp, location })
    return
  }
  readBoundedBody(res, maxBodyBytes, (err, body) => {
    if (err) {
      onReject(err)
      return
    }
    onResolve({ status, headers: normalizedHeaders, body: body ?? '', pinnedIp })
  })
}

async function executePinnedHop(params: {
  parsedUrl: URL
  method: 'GET' | 'HEAD'
  headers: Record<string, string>
  timeoutMs: number
  maxBodyBytes: number
  resolverCtx: TargetResolverContext
  ca?: string | Buffer | Array<string | Buffer>
}): Promise<SingleHopResult> {
  const { parsedUrl, method, headers, timeoutMs, maxBodyBytes, resolverCtx, ca } = params
  const hostname = stripIpBracketsAndZone(parsedUrl.hostname).toLowerCase()
  const protocol = parsedUrl.protocol === 'https:' ? 'https:' : 'http:'
  const port = parsedUrl.port ? Number(parsedUrl.port) : protocol === 'https:' ? 443 : 80

  const validation = await resolveAndValidateTarget(hostname, port, resolverCtx)
  if (!validation.allowed || !validation.pinnedIp || !validation.family) {
    throw new SsrfBlockedError(validation.reason ?? 'ssrf_blocked', parsedUrl.href, {
      host: hostname,
      resolvedIp: validation.resolvedIp,
    })
  }

  const pinnedIp = validation.pinnedIp
  const pinnedFamily = validation.family
  const transport = protocol === 'https:' ? https : http

  return await new Promise<SingleHopResult>((resolve, reject) => {
    let settled = false
    const settleResolve = (result: SingleHopResult): void => {
      if (settled) return
      settled = true
      clearTimeout(requestTimer)
      resolve(result)
    }
    const settleReject = (err: Error): void => {
      if (settled) return
      settled = true
      clearTimeout(requestTimer)
      reject(err)
    }

    const req = transport.request(
      {
        host: hostname,
        port,
        path: `${parsedUrl.pathname}${parsedUrl.search}`,
        method,
        headers: { ...headers, connection: 'close' },
        lookup: createPinnedLookup(pinnedIp, pinnedFamily),
        timeout: timeoutMs,
        createConnection: () =>
          createPinnedConnection({
            protocol,
            hostname,
            port,
            pinnedIp,
            pinnedFamily,
            connectTimeoutMs: timeoutMs,
            ca,
          }),
      },
      (res) =>
        handlePinnedResponse({
          res,
          pinnedIp,
          maxBodyBytes,
          onResolve: settleResolve,
          onReject: settleReject,
        })
    )

    const requestTimer = setTimeout(() => {
      req.destroy(new Error(`safeFetch timed out after ${timeoutMs}ms`))
    }, timeoutMs)

    req.on('timeout', () => {
      req.destroy(new Error(`safeFetch timed out after ${timeoutMs}ms`))
    })
    req.on('error', settleReject)
    req.end()
  })
}

export async function safeFetch(
  targetUrl: string,
  options: SafeFetchOptions = {}
): Promise<SafeFetchResponse> {
  const timeoutMs = clampBound(options.timeoutMs, DEFAULT_TIMEOUT_MS, 1, MAX_TIMEOUT_MS)
  const maxRedirects = clampBound(options.maxRedirects, DEFAULT_MAX_REDIRECTS, 0, MAX_ALLOWED_REDIRECTS)
  const maxBodyBytes = clampBound(options.maxBodyBytes, DEFAULT_MAX_BODY_BYTES, 1, 10 * 1024 * 1024)
  const resolverCtx: TargetResolverContext = options.resolverContext ?? {
    dnsLookup: options.dnsLookup ?? defaultDnsLookup,
    harnessResult: verifyHarnessAllowlistToken(options.harnessToken, options.harnessSecret),
  }

  const deadline = Date.now() + timeoutMs
  let currentUrl = targetUrl
  let currentMethod: 'GET' | 'HEAD' = options.method ?? 'GET'
  let currentHeaders: Record<string, string> = { ...(options.headers ?? {}) }

  for (let redirectCount = 0; redirectCount <= maxRedirects; redirectCount++) {
    const remainingMs = deadline - Date.now()
    if (remainingMs <= 0) {
      throw new Error(`safeFetch timed out after ${timeoutMs}ms`)
    }

    const parsedUrl = parseValidatedHttpUrl(currentUrl)
    const hop = await executePinnedHop({
      parsedUrl,
      method: currentMethod,
      headers: currentHeaders,
      timeoutMs: remainingMs,
      maxBodyBytes,
      resolverCtx,
      ca: options.ca,
    })

    if (!hop.location) {
      return {
        url: targetUrl,
        finalUrl: parsedUrl.href,
        status: hop.status,
        headers: hop.headers,
        body: hop.body,
        pinnedIp: hop.pinnedIp,
        redirectCount,
      }
    }

    if (redirectCount >= maxRedirects) {
      throw new Error(`Exceeded maximum redirect limit (${maxRedirects}) for ${targetUrl}`)
    }

    const nextUrl = new URL(hop.location, parsedUrl.href)
    if (nextUrl.origin !== parsedUrl.origin) {
      currentHeaders = stripSensitiveRedirectHeaders(currentHeaders)
    }
    currentUrl = nextUrl.href
    if (hop.status === 303) {
      currentMethod = 'GET'
    }
  }

  throw new Error(`Exceeded maximum redirect limit (${maxRedirects}) for ${targetUrl}`)
}
