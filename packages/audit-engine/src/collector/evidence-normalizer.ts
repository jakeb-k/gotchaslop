import type { BlockedRequestRecord } from '../network-guard/ssrf-proxy.js'
import type {
  CollectedEvidence,
  CollectorStatus,
  NormalizedBlockedRequest,
  NormalizedCookie,
  ScriptChunkRecord,
  SourceMapChunkRecord,
  ThirdPartyRequestRecord,
} from './types.js'

const VOLATILE_HEADERS = new Set([
  'age',
  'cf-ray',
  'connection',
  'date',
  'etag',
  'expires',
  'keep-alive',
  'last-modified',
  'nel',
  'report-to',
  'server-timing',
  'x-request-id',
])

export function normalizeHeaders(raw: Record<string, string>): Record<string, string> {
  const entries = Object.entries(raw)
    .map(([k, v]) => [k.toLowerCase(), v.trim()] as const)
    .filter(([k]) => !VOLATILE_HEADERS.has(k))
    .sort(([a], [b]) => a.localeCompare(b))
  return Object.fromEntries(entries)
}

export function sortRecord(record: Record<string, string>): Record<string, string> {
  return Object.fromEntries(
    Object.entries(record).sort(([a], [b]) => a.localeCompare(b))
  )
}

export function normalizeCookies(
  rawCookies: ReadonlyArray<NormalizedCookie>
): NormalizedCookie[] {
  return rawCookies
    .map((c) => ({
      name: c.name,
      value: c.value,
      domain: c.domain,
      path: c.path,
      httpOnly: c.httpOnly,
      secure: c.secure,
      sameSite: c.sameSite,
    }))
    .sort((a, b) =>
      `${a.domain}|${a.path}|${a.name}`.localeCompare(`${b.domain}|${b.path}|${b.name}`)
    )
}

export function normalizeBlockedRequests(
  proxyRecords: readonly BlockedRequestRecord[],
  clientRecords: readonly NormalizedBlockedRequest[] = []
): NormalizedBlockedRequest[] {
  const seen = new Set<string>()
  const normalized: NormalizedBlockedRequest[] = []

  const addRecord = (item: NormalizedBlockedRequest): void => {
    const key = JSON.stringify(item)
    if (!seen.has(key)) {
      seen.add(key)
      normalized.push(item)
    }
  }

  for (const r of clientRecords) {
    addRecord({
      method: r.method,
      url: r.url,
      host: r.host,
      port: r.port,
      ...(r.resolvedIp ? { resolvedIp: r.resolvedIp } : {}),
      reason: r.reason,
    })
  }

  for (const r of proxyRecords) {
    addRecord({
      method: r.method,
      url: r.url,
      host: r.host,
      port: r.port,
      ...(r.resolvedIp ? { resolvedIp: r.resolvedIp } : {}),
      reason: r.reason,
    })
  }

  return normalized.sort((a, b) =>
    `${a.host}:${a.port}:${a.url}:${a.reason}`.localeCompare(
      `${b.host}:${b.port}:${b.url}:${b.reason}`
    )
  )
}

export function normalizeThirdPartyRequests(
  records: Iterable<ThirdPartyRequestRecord>,
  finalUrl: string | null
): ThirdPartyRequestRecord[] {
  let finalOrigin = ''
  if (finalUrl) {
    try {
      finalOrigin = new URL(finalUrl).origin
    } catch {
      finalOrigin = ''
    }
  }
  if (!finalOrigin) return []

  return Array.from(records)
    .filter((r) => {
      try {
        const parsed = new URL(r.url)
        return (
          (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
          parsed.origin !== finalOrigin
        )
      } catch {
        return false
      }
    })
    .sort((a, b) =>
      `${a.url}|${a.method}|${a.resourceType}`.localeCompare(
        `${b.url}|${b.method}|${b.resourceType}`
      )
    )
}

export function normalizeScriptChunks(chunks: Iterable<ScriptChunkRecord>): ScriptChunkRecord[] {
  const byUrl = new Map<string, ScriptChunkRecord>()
  for (const chunk of chunks) {
    if (!byUrl.has(chunk.url)) {
      byUrl.set(chunk.url, chunk)
    }
  }
  return Array.from(byUrl.values()).sort((a, b) => a.url.localeCompare(b.url))
}

export function normalizeSourceMapChunks(
  chunks: Iterable<SourceMapChunkRecord>
): SourceMapChunkRecord[] {
  const byUrl = new Map<string, SourceMapChunkRecord>()
  for (const chunk of chunks) {
    if (!byUrl.has(chunk.url)) {
      byUrl.set(chunk.url, chunk)
    }
  }
  return Array.from(byUrl.values()).sort((a, b) => a.url.localeCompare(b.url))
}

export function emptyEvidence(
  targetUrl: string,
  status: CollectorStatus,
  overrides: Partial<CollectedEvidence> = {}
): CollectedEvidence {
  return {
    status,
    targetUrl,
    finalUrl: null,
    statusCode: null,
    responseHeaders: {},
    title: null,
    renderedHtml: null,
    domText: null,
    scriptUrls: [],
    sourceMapUrls: [],
    scriptChunks: [],
    sourceMapChunks: [],
    cookies: [],
    localStorage: {},
    sessionStorage: {},
    thirdPartyRequests: [],
    blockedRequests: [],
    axeFindings: [],
    ...overrides,
  }
}

export function serializeEvidenceDeterministically(evidence: CollectedEvidence): string {
  return JSON.stringify(evidence, null, 2)
}
