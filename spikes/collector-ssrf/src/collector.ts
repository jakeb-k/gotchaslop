import { chromium, type Browser, type Response } from 'playwright-core';
import { SsrfProxyServer, type SsrfProxyOptions } from './ssrf-proxy.js';

export type CollectorStatus =
  | 'ok'
  | 'incomplete_blocked_by_control'
  | 'blocked_by_ssrf'
  | 'error';

export type ControlStopReason =
  | 'http_403'
  | 'http_429'
  | 'captcha_challenge'
  | 'login_wall';

export interface NormalizedCookie {
  name: string;
  value: string;
  domain: string;
  path: string;
  httpOnly: boolean;
  secure: boolean;
  sameSite: string;
}

export interface ThirdPartyRequestRecord {
  url: string;
  resourceType: string;
  method: string;
  status: number | null;
}

export interface NormalizedBlockedRequest {
  method: string;
  url: string;
  host: string;
  port: number;
  resolvedIp?: string;
  reason: string;
}

export interface CollectedEvidence {
  status: CollectorStatus;
  controlReason?: ControlStopReason;
  errorMessage?: string;
  targetUrl: string;
  finalUrl: string | null;
  statusCode: number | null;
  responseHeaders: Record<string, string>;
  title: string | null;
  domText: string | null;
  scriptUrls: string[];
  cookies: NormalizedCookie[];
  localStorage: Record<string, string>;
  sessionStorage: Record<string, string>;
  thirdPartyRequests: ThirdPartyRequestRecord[];
  blockedRequests: NormalizedBlockedRequest[];
}

export interface CollectorOptions {
  proxy?: SsrfProxyServer;
  proxyOptions?: SsrfProxyOptions;
  navigationTimeoutMs?: number;
  settleWaitMs?: number;
}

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
]);

const CAPTCHA_MARKERS: ReadonlyArray<RegExp> = [
  /cf-turnstile/i,
  /challenges\.cloudflare\.com/i,
  /challenge-platform/i,
  /g-recaptcha/i,
  /h-captcha/i,
  /verify you are human/i,
  /checking if the site connection is secure/i,
];

const LOGIN_PATH_PATTERN = /(^|\/)(login|signin|sign-in|auth\/login)(\/|$)/i;

function normalizeHeaders(raw: Record<string, string>): Record<string, string> {
  const entries = Object.entries(raw)
    .map(([k, v]) => [k.toLowerCase(), v.trim()] as const)
    .filter(([k]) => !VOLATILE_HEADERS.has(k))
    .sort(([a], [b]) => a.localeCompare(b));
  return Object.fromEntries(entries);
}

function sortRecord(record: Record<string, string>): Record<string, string> {
  return Object.fromEntries(
    Object.entries(record).sort(([a], [b]) => a.localeCompare(b)),
  );
}

function normalizeBlockedRequests(
  records: ReturnType<SsrfProxyServer['getBlockedRequests']>,
): NormalizedBlockedRequest[] {
  const seen = new Set<string>();
  const normalized: NormalizedBlockedRequest[] = [];
  for (const r of records) {
    const item: NormalizedBlockedRequest = {
      method: r.method,
      url: r.url,
      host: r.host,
      port: r.port,
      ...(r.resolvedIp ? { resolvedIp: r.resolvedIp } : {}),
      reason: r.reason,
    };
    const key = JSON.stringify(item);
    if (!seen.has(key)) {
      seen.add(key);
      normalized.push(item);
    }
  }
  return normalized.sort((a, b) =>
    `${a.host}:${a.port}:${a.url}:${a.reason}`.localeCompare(
      `${b.host}:${b.port}:${b.url}:${b.reason}`,
    ),
  );
}

function emptyEvidence(
  targetUrl: string,
  status: CollectorStatus,
  overrides: Partial<CollectedEvidence> = {},
): CollectedEvidence {
  return {
    status,
    targetUrl,
    finalUrl: null,
    statusCode: null,
    responseHeaders: {},
    title: null,
    domText: null,
    scriptUrls: [],
    cookies: [],
    localStorage: {},
    sessionStorage: {},
    thirdPartyRequests: [],
    blockedRequests: [],
    ...overrides,
  };
}

export function serializeEvidenceDeterministically(evidence: CollectedEvidence): string {
  return JSON.stringify(evidence, null, 2);
}

export async function collectUrl(
  targetUrl: string,
  options: CollectorOptions = {},
): Promise<CollectedEvidence> {
  // Layer 1: Pre-navigation URL scheme enforcement (blocks file://, ftp://, data:, javascript:, etc.)
  let parsedTarget: URL;
  try {
    parsedTarget = new URL(targetUrl);
  } catch {
    return emptyEvidence(targetUrl, 'blocked_by_ssrf', {
      errorMessage: 'Invalid target URL',
      blockedRequests: [
        {
          method: 'NAVIGATE',
          url: targetUrl,
          host: '',
          port: 0,
          reason: 'invalid_url',
        },
      ],
    });
  }

  if (parsedTarget.protocol !== 'http:' && parsedTarget.protocol !== 'https:') {
    return emptyEvidence(targetUrl, 'blocked_by_ssrf', {
      errorMessage: `Disallowed URL scheme: ${parsedTarget.protocol}`,
      blockedRequests: [
        {
          method: 'NAVIGATE',
          url: targetUrl,
          host: parsedTarget.hostname,
          port: 0,
          reason: `disallowed_scheme:${parsedTarget.protocol}`,
        },
      ],
    });
  }

  const ownsProxy = !options.proxy;
  const proxy = options.proxy ?? new SsrfProxyServer(options.proxyOptions);
  if (ownsProxy) {
    await proxy.start();
  }

  const navigationTimeoutMs = options.navigationTimeoutMs ?? 15_000;
  const settleWaitMs = options.settleWaitMs ?? 150;
  const blockedBefore = proxy.getBlockedRequests().length;
  const clientBlocked: NormalizedBlockedRequest[] = [];

  let browser: Browser | undefined;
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
    });

    const context = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      userAgent: 'GotchaSlop-Collector/0.1 (Deterministic)',
      javaScriptEnabled: true,
    });

    // Defense-in-depth: abort any non-http(s) request inside Chromium (e.g. file://, ftp://)
    await context.route('**/*', async (route) => {
      const req = route.request();
      const reqUrl = req.url();
      try {
        const u = new URL(reqUrl);
        if (
          u.protocol !== 'http:' &&
          u.protocol !== 'https:' &&
          u.protocol !== 'data:' &&
          u.protocol !== 'blob:'
        ) {
          clientBlocked.push({
            method: req.method(),
            url: reqUrl,
            host: u.hostname,
            port: 0,
            reason: `disallowed_scheme:${u.protocol}`,
          });
          await route.abort('blockedbyclient');
          return;
        }
      } catch {
        await route.abort('blockedbyclient');
        return;
      }
      await route.continue();
    });

    const page = await context.newPage();

    const observedNetworkRequests = new Map<
      string,
      { url: string; resourceType: string; method: string; status: number | null }
    >();
    const observedScriptUrls = new Set<string>();

    page.on('request', (req) => {
      const url = req.url();
      const resourceType = req.resourceType();
      const method = req.method();
      const key = `${method} ${resourceType} ${url}`;
      if (!observedNetworkRequests.has(key)) {
        observedNetworkRequests.set(key, { url, resourceType, method, status: null });
      }
      if (resourceType === 'script') {
        observedScriptUrls.add(url);
      }
    });

    page.on('response', (res) => {
      const req = res.request();
      const key = `${req.method()} ${req.resourceType()} ${req.url()}`;
      const existing = observedNetworkRequests.get(key);
      if (existing) {
        existing.status = res.status();
      }
    });

    let mainResponse: Response | null = null;
    let navigationError: Error | null = null;

    try {
      mainResponse = await page.goto(targetUrl, {
        waitUntil: 'load',
        timeout: navigationTimeoutMs,
      });
    } catch (err) {
      navigationError = err instanceof Error ? err : new Error(String(err));
    }

    const proxyNewBlocks = normalizeBlockedRequests(
      proxy.getBlockedRequests().slice(blockedBefore),
    );
    const allBlocked = [...clientBlocked, ...proxyNewBlocks].sort((a, b) =>
      `${a.host}:${a.port}:${a.url}:${a.reason}`.localeCompare(
        `${b.host}:${b.port}:${b.url}:${b.reason}`,
      ),
    );

    // Determine whether the main navigation was blocked by the SSRF proxy
    const mainStatus = mainResponse ? mainResponse.status() : null;
    const finalUrl = mainResponse ? mainResponse.url() : page.url() || null;

    const mainDocWasProxyBlocked =
      (navigationError !== null && allBlocked.length > 0) ||
      (mainStatus === 403 &&
        proxyNewBlocks.some((b) => {
          if (!finalUrl) return true;
          try {
            const fu = new URL(finalUrl);
            return b.host === fu.hostname.replace(/^\[|\]$/g, '').toLowerCase();
          } catch {
            return b.url === finalUrl;
          }
        }));

    if (mainDocWasProxyBlocked) {
      return emptyEvidence(targetUrl, 'blocked_by_ssrf', {
        finalUrl,
        statusCode: mainStatus,
        blockedRequests: allBlocked,
        errorMessage: navigationError?.message ?? 'Navigation blocked by SSRF proxy',
      });
    }

    if (navigationError && !mainResponse) {
      return emptyEvidence(targetUrl, 'error', {
        finalUrl,
        blockedRequests: allBlocked,
        errorMessage: navigationError.message,
      });
    }

    const responseHeaders = mainResponse ? normalizeHeaders(await mainResponse.allHeaders()) : {};

    // Control-stop check 1: HTTP 403 / 429 / 401 from target origin
    if (mainStatus === 403) {
      return emptyEvidence(targetUrl, 'incomplete_blocked_by_control', {
        controlReason: 'http_403',
        finalUrl,
        statusCode: 403,
        responseHeaders,
        blockedRequests: allBlocked,
      });
    }

    if (mainStatus === 429) {
      return emptyEvidence(targetUrl, 'incomplete_blocked_by_control', {
        controlReason: 'http_429',
        finalUrl,
        statusCode: 429,
        responseHeaders,
        blockedRequests: allBlocked,
      });
    }

    if (mainStatus === 401) {
      return emptyEvidence(targetUrl, 'incomplete_blocked_by_control', {
        controlReason: 'login_wall',
        finalUrl,
        statusCode: 401,
        responseHeaders,
        blockedRequests: allBlocked,
      });
    }

    if (settleWaitMs > 0) {
      await page.waitForTimeout(settleWaitMs);
    }

    // Extract DOM & storage state
    const pageSnapshot = await page.evaluate(() => {
      const title = document.title ?? '';
      const html = document.documentElement?.outerHTML ?? '';
      const rawText = document.body?.innerText ?? '';
      const domText = rawText.replace(/\s+/g, ' ').trim();
      const scriptSrcs = Array.from(document.querySelectorAll('script[src]'))
        .map((el) => (el as HTMLScriptElement).src)
        .filter(Boolean);
      const hasPasswordInput = document.querySelector('input[type="password"]') !== null;

      const ls: Record<string, string> = {};
      try {
        for (let i = 0; i < window.localStorage.length; i++) {
          const k = window.localStorage.key(i);
          if (k !== null) ls[k] = window.localStorage.getItem(k) ?? '';
        }
      } catch {
        // Storage unavailable on opaque origins
      }

      const ss: Record<string, string> = {};
      try {
        for (let i = 0; i < window.sessionStorage.length; i++) {
          const k = window.sessionStorage.key(i);
          if (k !== null) ss[k] = window.sessionStorage.getItem(k) ?? '';
        }
      } catch {
        // Storage unavailable on opaque origins
      }

      return { title, html, domText, scriptSrcs, hasPasswordInput, ls, ss };
    });

    // Control-stop check 2: CAPTCHA / anti-bot challenge markers
    const hasCaptchaMarker = CAPTCHA_MARKERS.some(
      (re) => re.test(pageSnapshot.html) || re.test(pageSnapshot.domText),
    );
    if (hasCaptchaMarker) {
      return emptyEvidence(targetUrl, 'incomplete_blocked_by_control', {
        controlReason: 'captcha_challenge',
        finalUrl,
        statusCode: mainStatus,
        responseHeaders,
        title: pageSnapshot.title || null,
        blockedRequests: allBlocked,
      });
    }

    // Control-stop check 3: Login wall redirect
    if (finalUrl) {
      try {
        const finalParsed = new URL(finalUrl);
        const redirectedToLogin =
          LOGIN_PATH_PATTERN.test(finalParsed.pathname) &&
          !LOGIN_PATH_PATTERN.test(parsedTarget.pathname);
        if (redirectedToLogin && pageSnapshot.hasPasswordInput) {
          return emptyEvidence(targetUrl, 'incomplete_blocked_by_control', {
            controlReason: 'login_wall',
            finalUrl,
            statusCode: mainStatus,
            responseHeaders,
            title: pageSnapshot.title || null,
            blockedRequests: allBlocked,
          });
        }
      } catch {
        // Ignore URL parse error
      }
    }

    for (const s of pageSnapshot.scriptSrcs) {
      observedScriptUrls.add(s);
    }

    const rawCookies = await context.cookies();
    const cookies: NormalizedCookie[] = rawCookies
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
        `${a.domain}|${a.path}|${a.name}`.localeCompare(`${b.domain}|${b.path}|${b.name}`),
      );

    let finalOrigin = '';
    if (finalUrl) {
      try {
        finalOrigin = new URL(finalUrl).origin;
      } catch {
        finalOrigin = '';
      }
    }

    const thirdPartyRequests: ThirdPartyRequestRecord[] = Array.from(
      observedNetworkRequests.values(),
    )
      .filter((r) => {
        if (!finalOrigin) return false;
        try {
          const u = new URL(r.url);
          return (u.protocol === 'http:' || u.protocol === 'https:') && u.origin !== finalOrigin;
        } catch {
          return false;
        }
      })
      .sort((a, b) =>
        `${a.url}|${a.method}|${a.resourceType}`.localeCompare(
          `${b.url}|${b.method}|${b.resourceType}`,
        ),
      );

    const finalProxyBlocks = normalizeBlockedRequests(
      proxy.getBlockedRequests().slice(blockedBefore),
    );
    const finalBlocked = [...clientBlocked, ...finalProxyBlocks].sort((a, b) =>
      `${a.host}:${a.port}:${a.url}:${a.reason}`.localeCompare(
        `${b.host}:${b.port}:${b.url}:${b.reason}`,
      ),
    );

    return {
      status: 'ok',
      targetUrl,
      finalUrl,
      statusCode: mainStatus,
      responseHeaders,
      title: pageSnapshot.title || null,
      domText: pageSnapshot.domText || null,
      scriptUrls: Array.from(observedScriptUrls).sort((a, b) => a.localeCompare(b)),
      cookies,
      localStorage: sortRecord(pageSnapshot.ls),
      sessionStorage: sortRecord(pageSnapshot.ss),
      thirdPartyRequests,
      blockedRequests: finalBlocked,
    };
  } finally {
    if (browser) {
      await browser.close();
    }
    if (ownsProxy) {
      await proxy.stop();
    }
  }
}
