import type { Response } from 'playwright-core'
import { safeFetch, SsrfBlockedError } from '../network-guard/safe-fetch.js'
import type { TargetResolverContext } from '../network-guard/target-resolver.js'
import type {
  NormalizedBlockedRequest,
  ScriptChunkRecord,
  SourceMapChunkRecord,
} from './types.js'

const SOURCE_MAP_COMMENT_RE = /\/\/[#@]\s*sourceMappingURL=([^\s'"]+)/g

export function extractSourceMappingUrl(
  scriptUrl: string,
  headers: Record<string, string>,
  body: string
): string | undefined {
  const headerRef = headers['sourcemap'] ?? headers['x-sourcemap']
  let rawRef = headerRef?.trim()

  if (!rawRef) {
    let lastMatch: string | undefined
    SOURCE_MAP_COMMENT_RE.lastIndex = 0
    let match: RegExpExecArray | null
    while ((match = SOURCE_MAP_COMMENT_RE.exec(body)) !== null) {
      if (match[1]) {
        lastMatch = match[1].trim()
      }
    }
    rawRef = lastMatch
  }

  if (!rawRef || rawRef.startsWith('data:')) {
    return undefined
  }

  try {
    return new URL(rawRef, scriptUrl).href
  } catch {
    return undefined
  }
}

export function isScriptResponse(res: Response): boolean {
  const req = res.request()
  if (req.resourceType() === 'script') return true
  const url = res.url().split('?')[0] ?? ''
  return url.endsWith('.js') || url.endsWith('.mjs')
}

export async function captureScriptResponse(params: {
  res: Response
  maxChunkBytes: number
  scriptChunks: ScriptChunkRecord[]
  sourceMapUrls: Set<string>
}): Promise<void> {
  const { res, maxChunkBytes, scriptChunks, sourceMapUrls } = params
  const status = res.status()
  if (status < 200 || status >= 400) return

  let rawBody: Buffer
  try {
    rawBody = await res.body()
  } catch {
    return
  }

  const boundedBody =
    rawBody.length > maxChunkBytes
      ? rawBody.subarray(0, maxChunkBytes).toString('utf8')
      : rawBody.toString('utf8')

  const headers = res.headers()
  const url = res.url()
  const sourceMapUrl = extractSourceMappingUrl(url, headers, boundedBody)
  if (sourceMapUrl) {
    sourceMapUrls.add(sourceMapUrl)
  }

  scriptChunks.push({
    url,
    status,
    contentType: headers['content-type'] ?? null,
    body: boundedBody,
    ...(sourceMapUrl ? { sourceMapUrl } : {}),
  })
}

export async function fetchDiscoveredSourceMaps(params: {
  sourceMapUrls: Iterable<string>
  resolverContext: TargetResolverContext
  maxChunkBytes: number
  maxChunks: number
  timeoutMs: number
}): Promise<{
  chunks: SourceMapChunkRecord[]
  blocked: NormalizedBlockedRequest[]
}> {
  const chunks: SourceMapChunkRecord[] = []
  const blocked: NormalizedBlockedRequest[] = []
  const urls = Array.from(new Set(params.sourceMapUrls)).sort((a, b) => a.localeCompare(b))

  for (const mapUrl of urls.slice(0, params.maxChunks)) {
    try {
      const response = await safeFetch(mapUrl, {
        resolverContext: params.resolverContext,
        timeoutMs: params.timeoutMs,
        maxBodyBytes: params.maxChunkBytes,
      })
      if (response.status >= 200 && response.status < 300) {
        chunks.push({
          url: response.finalUrl,
          status: response.status,
          body: response.body,
        })
      }
    } catch (err) {
      if (err instanceof SsrfBlockedError) {
        blocked.push({
          method: 'GET',
          url: err.url,
          host: err.host ?? '',
          port: 0,
          ...(err.resolvedIp ? { resolvedIp: err.resolvedIp } : {}),
          reason: err.reason,
        })
      }
    }
  }

  return { chunks, blocked }
}
