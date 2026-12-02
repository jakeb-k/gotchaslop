import type { BrowserContext, Page } from 'playwright-core'
import { captureScriptResponse, isScriptResponse } from './chunk-capture.js'
import { emptyEvidence } from './evidence-normalizer.js'
import type {
  CollectedEvidence,
  NormalizedBlockedRequest,
  ScriptChunkRecord,
  ThirdPartyRequestRecord,
} from './types.js'

const ALLOWED_BROWSER_SCHEMES = new Set(['http:', 'https:', 'data:', 'blob:'])

export interface PageSnapshot {
  title: string
  renderedHtml: string
  domText: string
  scriptSrcs: string[]
  hasPasswordInput: boolean
  ls: Record<string, string>
  ss: Record<string, string>
}

export interface NetworkRecorder {
  observedRequests: Map<string, ThirdPartyRequestRecord>
  observedScriptUrls: Set<string>
  sourceMapUrls: Set<string>
  scriptChunks: ScriptChunkRecord[]
  pendingReads: Array<Promise<void>>
}

export function validateInitialUrl(targetUrl: string): CollectedEvidence | null {
  let parsed: URL
  try {
    parsed = new URL(targetUrl)
  } catch {
    return emptyEvidence(targetUrl, 'blocked_by_ssrf', {
      errorMessage: 'Invalid target URL',
      blockedRequests: [{ method: 'NAVIGATE', url: targetUrl, host: '', port: 0, reason: 'invalid_url' }],
    })
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return emptyEvidence(targetUrl, 'blocked_by_ssrf', {
      errorMessage: `Disallowed URL scheme: ${parsed.protocol}`,
      blockedRequests: [
        {
          method: 'NAVIGATE',
          url: targetUrl,
          host: parsed.hostname,
          port: 0,
          reason: `disallowed_scheme:${parsed.protocol}`,
        },
      ],
    })
  }
  return null
}

export async function installSchemeRouteGuard(
  context: BrowserContext,
  clientBlocked: NormalizedBlockedRequest[]
): Promise<void> {
  await context.route('**/*', async (route) => {
    const req = route.request()
    const reqUrl = req.url()
    try {
      const u = new URL(reqUrl)
      if (!ALLOWED_BROWSER_SCHEMES.has(u.protocol)) {
        clientBlocked.push({
          method: req.method(),
          url: reqUrl,
          host: u.hostname,
          port: 0,
          reason: `disallowed_scheme:${u.protocol}`,
        })
        await route.abort('blockedbyclient')
        return
      }
    } catch {
      await route.abort('blockedbyclient')
      return
    }
    await route.continue()
  })
}

export function attachNetworkListeners(
  page: Page,
  maxChunkBytes: number,
  maxChunks: number
): NetworkRecorder {
  const recorder: NetworkRecorder = {
    observedRequests: new Map(),
    observedScriptUrls: new Set(),
    sourceMapUrls: new Set(),
    scriptChunks: [],
    pendingReads: [],
  }

  page.on('request', (req) => {
    const url = req.url()
    const resourceType = req.resourceType()
    const method = req.method()
    const key = `${method} ${resourceType} ${url}`
    if (!recorder.observedRequests.has(key)) {
      recorder.observedRequests.set(key, { url, resourceType, method, status: null })
    }
    if (resourceType === 'script') recorder.observedScriptUrls.add(url)
    if ((url.split('?')[0] ?? '').endsWith('.map')) recorder.sourceMapUrls.add(url)
  })

  page.on('response', (res) => {
    const req = res.request()
    const existing = recorder.observedRequests.get(`${req.method()} ${req.resourceType()} ${req.url()}`)
    if (existing) existing.status = res.status()
    if (isScriptResponse(res) && recorder.pendingReads.length < maxChunks) {
      recorder.pendingReads.push(
        captureScriptResponse({
          res,
          maxChunkBytes,
          scriptChunks: recorder.scriptChunks,
          sourceMapUrls: recorder.sourceMapUrls,
        })
      )
    }
  })

  return recorder
}

export async function extractPageSnapshot(page: Page): Promise<PageSnapshot> {
  return await page.evaluate(() => {
    const title = document.title ?? ''
    const renderedHtml = document.documentElement?.outerHTML ?? ''
    const domText = (document.body?.innerText ?? '').replace(/\s+/g, ' ').trim()
    const scriptSrcs = Array.from(document.querySelectorAll('script[src]'))
      .map((el) => (el as HTMLScriptElement).src)
      .filter(Boolean)
    const hasPasswordInput = document.querySelector('input[type="password"]') !== null

    const readStorage = (storage: Storage): Record<string, string> => {
      const out: Record<string, string> = {}
      try {
        for (let i = 0; i < storage.length; i++) {
          const k = storage.key(i)
          if (k !== null) out[k] = storage.getItem(k) ?? ''
        }
      } catch {
        // Storage unavailable on opaque origins
      }
      return out
    }

    return {
      title,
      renderedHtml,
      domText,
      scriptSrcs,
      hasPasswordInput,
      ls: readStorage(window.localStorage),
      ss: readStorage(window.sessionStorage),
    }
  })
}
