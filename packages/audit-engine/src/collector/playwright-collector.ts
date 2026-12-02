import { chromium, type Browser, type BrowserContext, type Page, type Response } from 'playwright-core'
import { SsrfProxyServer } from '../network-guard/ssrf-proxy.js'
import { runAxeOnPage } from './axe-runner.js'
import { fetchDiscoveredSourceMaps } from './chunk-capture.js'
import { detectHttpControlStop, detectPageControlStop } from './control-stop.js'
import {
  emptyEvidence,
  normalizeBlockedRequests,
  normalizeCookies,
  normalizeHeaders,
  normalizeScriptChunks,
  normalizeSourceMapChunks,
  normalizeThirdPartyRequests,
  sortRecord,
} from './evidence-normalizer.js'
import {
  attachNetworkListeners,
  extractPageSnapshot,
  installSchemeRouteGuard,
  type NetworkRecorder,
  validateInitialUrl,
} from './page-observers.js'
import type {
  CollectedEvidence,
  CollectorOptions,
  NormalizedBlockedRequest,
} from './types.js'

const DEFAULT_NAVIGATION_TIMEOUT_MS = 15_000
const DEFAULT_SETTLE_WAIT_MS = 150
const DEFAULT_MAX_CHUNK_BYTES = 512 * 1024
const DEFAULT_MAX_CHUNKS = 50

interface ResolvedCollectorSettings {
  navigationTimeoutMs: number
  settleWaitMs: number
  maxChunkBytes: number
  maxChunks: number
  runAxe: boolean
  collectSourceMaps: boolean
}

function resolveSettings(options: CollectorOptions): ResolvedCollectorSettings {
  return {
    navigationTimeoutMs: options.navigationTimeoutMs ?? DEFAULT_NAVIGATION_TIMEOUT_MS,
    settleWaitMs: options.settleWaitMs ?? DEFAULT_SETTLE_WAIT_MS,
    maxChunkBytes: options.maxChunkBytes ?? DEFAULT_MAX_CHUNK_BYTES,
    maxChunks: options.maxChunks ?? DEFAULT_MAX_CHUNKS,
    runAxe: options.runAxe !== false,
    collectSourceMaps: options.collectSourceMaps !== false,
  }
}

function isMainDocProxyBlocked(params: {
  navigationError: Error | null
  mainStatus: number | null
  finalUrl: string | null
  allBlocked: NormalizedBlockedRequest[]
  proxyBlocks: NormalizedBlockedRequest[]
}): boolean {
  if (params.navigationError && params.allBlocked.length > 0) return true
  if (params.mainStatus !== 403) return false
  return params.proxyBlocks.some((b) => {
    if (!params.finalUrl) return true
    try {
      const fu = new URL(params.finalUrl)
      return b.host === fu.hostname.replace(/^\[|\]$/g, '').toLowerCase()
    } catch {
      return b.url === params.finalUrl
    }
  })
}

async function performNavigation(
  page: Page,
  targetUrl: string,
  timeout: number
): Promise<{ mainResponse: Response | null; navigationError: Error | null }> {
  try {
    const mainResponse = await page.goto(targetUrl, { waitUntil: 'load', timeout })
    return { mainResponse, navigationError: null }
  } catch (err) {
    return { mainResponse: null, navigationError: err instanceof Error ? err : new Error(String(err)) }
  }
}

async function navigateAndCheckEarlyStop(params: {
  page: Page
  targetUrl: string
  proxy: SsrfProxyServer
  blockedBefore: number
  clientBlocked: NormalizedBlockedRequest[]
  navigationTimeoutMs: number
}): Promise<
  | { earlyEvidence: CollectedEvidence }
  | { mainStatus: number | null; finalUrl: string | null; responseHeaders: Record<string, string> }
> {
  const { page, targetUrl, proxy, blockedBefore, clientBlocked, navigationTimeoutMs } = params
  const { mainResponse, navigationError } = await performNavigation(page, targetUrl, navigationTimeoutMs)

  const proxyBlocks = normalizeBlockedRequests(proxy.getBlockedRequests().slice(blockedBefore))
  const allBlocked = normalizeBlockedRequests(proxy.getBlockedRequests().slice(blockedBefore), clientBlocked)
  const mainStatus = mainResponse ? mainResponse.status() : null
  const finalUrl = mainResponse ? mainResponse.url() : page.url() || null

  if (isMainDocProxyBlocked({ navigationError, mainStatus, finalUrl, allBlocked, proxyBlocks })) {
    return {
      earlyEvidence: emptyEvidence(targetUrl, 'blocked_by_ssrf', {
        finalUrl,
        statusCode: mainStatus,
        blockedRequests: allBlocked,
        errorMessage: navigationError?.message ?? 'Navigation blocked by SSRF proxy',
      }),
    }
  }
  if (navigationError && !mainResponse) {
    return {
      earlyEvidence: emptyEvidence(targetUrl, 'error', {
        finalUrl,
        blockedRequests: allBlocked,
        errorMessage: navigationError.message,
      }),
    }
  }

  const responseHeaders = mainResponse ? normalizeHeaders(await mainResponse.allHeaders()) : {}
  const httpStop = detectHttpControlStop(mainStatus)
  if (httpStop) {
    return {
      earlyEvidence: emptyEvidence(targetUrl, 'incomplete_blocked_by_control', {
        controlReason: httpStop,
        finalUrl,
        statusCode: mainStatus,
        responseHeaders,
        blockedRequests: allBlocked,
      }),
    }
  }
  return { mainStatus, finalUrl, responseHeaders }
}

async function collectArtifactsAfterLoad(params: {
  page: Page
  context: BrowserContext
  targetUrl: string
  proxy: SsrfProxyServer
  blockedBefore: number
  clientBlocked: NormalizedBlockedRequest[]
  recorder: NetworkRecorder
  nav: { mainStatus: number | null; finalUrl: string | null; responseHeaders: Record<string, string> }
  options: CollectorOptions
}): Promise<CollectedEvidence> {
  const { page, context, targetUrl, proxy, blockedBefore, clientBlocked, recorder, nav, options } = params
  const settings = resolveSettings(options)

  if (settings.settleWaitMs > 0) await page.waitForTimeout(settings.settleWaitMs)
  await Promise.allSettled(recorder.pendingReads)

  const snapshot = await extractPageSnapshot(page)
  const pageStop = detectPageControlStop({
    targetUrl,
    finalUrl: nav.finalUrl,
    html: snapshot.renderedHtml,
    domText: snapshot.domText,
    hasPasswordInput: snapshot.hasPasswordInput,
  })
  if (pageStop) {
    return emptyEvidence(targetUrl, 'incomplete_blocked_by_control', {
      controlReason: pageStop,
      finalUrl: nav.finalUrl,
      statusCode: nav.mainStatus,
      responseHeaders: nav.responseHeaders,
      title: snapshot.title || null,
      blockedRequests: normalizeBlockedRequests(proxy.getBlockedRequests().slice(blockedBefore), clientBlocked),
    })
  }

  for (const s of snapshot.scriptSrcs) recorder.observedScriptUrls.add(s)

  const sourceMapResult = settings.collectSourceMaps
    ? await fetchDiscoveredSourceMaps({
        sourceMapUrls: recorder.sourceMapUrls,
        resolverContext: proxy.getResolverContext(),
        maxChunkBytes: settings.maxChunkBytes,
        maxChunks: settings.maxChunks,
        timeoutMs: settings.navigationTimeoutMs,
      })
    : { chunks: [], blocked: [] }

  const axeFindings = settings.runAxe ? await runAxeOnPage(page, options.axeOptions) : []
  const finalBlocked = normalizeBlockedRequests(
    proxy.getBlockedRequests().slice(blockedBefore),
    [...clientBlocked, ...sourceMapResult.blocked]
  )

  return {
    status: 'ok',
    targetUrl,
    finalUrl: nav.finalUrl,
    statusCode: nav.mainStatus,
    responseHeaders: nav.responseHeaders,
    title: snapshot.title || null,
    renderedHtml: snapshot.renderedHtml || null,
    domText: snapshot.domText || null,
    scriptUrls: Array.from(recorder.observedScriptUrls).sort((a, b) => a.localeCompare(b)),
    sourceMapUrls: Array.from(recorder.sourceMapUrls).sort((a, b) => a.localeCompare(b)),
    scriptChunks: normalizeScriptChunks(recorder.scriptChunks),
    sourceMapChunks: normalizeSourceMapChunks(sourceMapResult.chunks),
    cookies: normalizeCookies(await context.cookies()),
    localStorage: sortRecord(snapshot.ls),
    sessionStorage: sortRecord(snapshot.ss),
    thirdPartyRequests: normalizeThirdPartyRequests(recorder.observedRequests.values(), nav.finalUrl),
    blockedRequests: finalBlocked,
    axeFindings,
  }
}

async function runBrowserCollection(
  targetUrl: string,
  proxy: SsrfProxyServer,
  options: CollectorOptions
): Promise<CollectedEvidence> {
  const settings = resolveSettings(options)
  const blockedBefore = proxy.getBlockedRequests().length
  const clientBlocked: NormalizedBlockedRequest[] = []
  let browser: Browser | undefined

  try {
    browser = await chromium.launch({
      headless: true,
      args: [
        `--proxy-server=${proxy.url}`,
        '--proxy-bypass-list=<-loopback>',
        '--webrtc-ip-handling-policy=disable_non_proxied_udp',
        '--disable-gpu',
        '--no-first-run',
        '--disable-background-networking',
        '--disable-default-apps',
        '--disable-extensions',
      ],
    })
    const context = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      userAgent: 'GotchaSlop-Collector/0.1 (Deterministic)',
      javaScriptEnabled: true,
    })
    await installSchemeRouteGuard(context, clientBlocked)
    const page = await context.newPage()
    const recorder = attachNetworkListeners(page, settings.maxChunkBytes, settings.maxChunks)

    const nav = await navigateAndCheckEarlyStop({
      page,
      targetUrl,
      proxy,
      blockedBefore,
      clientBlocked,
      navigationTimeoutMs: settings.navigationTimeoutMs,
    })
    if ('earlyEvidence' in nav) return nav.earlyEvidence

    return await collectArtifactsAfterLoad({
      page,
      context,
      targetUrl,
      proxy,
      blockedBefore,
      clientBlocked,
      recorder,
      nav,
      options,
    })
  } catch (err) {
    return emptyEvidence(targetUrl, 'error', {
      blockedRequests: normalizeBlockedRequests(proxy.getBlockedRequests().slice(blockedBefore), clientBlocked),
      errorMessage: err instanceof Error ? err.message : String(err),
    })
  } finally {
    if (browser) {
      try {
        await browser.close()
      } catch {
        // Ignore teardown errors when browser crashed or already exited
      }
    }
  }
}

export async function collectUrl(
  targetUrl: string,
  options: CollectorOptions = {}
): Promise<CollectedEvidence> {
  const blocked = validateInitialUrl(targetUrl)
  if (blocked) return blocked

  const ownsProxy = !options.proxy
  const proxy = options.proxy ?? new SsrfProxyServer(options.proxyOptions)
  if (ownsProxy) await proxy.start()

  try {
    return await runBrowserCollection(targetUrl, proxy, options)
  } finally {
    if (ownsProxy) await proxy.stop()
  }
}
