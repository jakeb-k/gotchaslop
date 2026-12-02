import assert from 'node:assert/strict'
import { Buffer } from 'node:buffer'
import http from 'node:http'
import net from 'node:net'
import { after, before, describe, it } from 'node:test'
import { setTimeout } from 'node:timers'
import { URL, pathToFileURL } from 'node:url'
import { captureScriptResponse } from '../dist/collector/chunk-capture.js'
import {
  collectUrl,
  serializeEvidenceDeterministically,
} from '../dist/collector/index.js'
import {
  SsrfBlockedError,
  SsrfProxyServer,
  buildTlsConnectOptions,
  createPinnedConnection,
  safeFetch,
  signHarnessAllowlistToken,
} from '../dist/network-guard/index.js'

const HARNESS_SECRET = 'gotchaslop-k04-test-harness-secret-2026-32plus'
const FIXTURE_HOST = 'fixture.gotchaslop.test'
const CDN_HOST = 'cdn.gotchaslop.test'
const REBIND_HOST = 'rebind.gotchaslop.test'

function futureExpiry(ms = 120_000) {
  return Date.now() + ms
}

async function startServer(handler, host = '127.0.0.1') {
  const server = http.createServer(handler)
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, host, () => {
      server.removeListener('error', reject)
      resolve()
    })
  })
  const addr = server.address()
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to obtain ephemeral port')
  }
  return { server, port: addr.port }
}

async function closeServer(server) {
  server.closeAllConnections?.()
  await new Promise((resolve) => server.close(() => resolve()))
}

function sendRawConnect(proxyPort, targetAuthority) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: '127.0.0.1', port: proxyPort }, () => {
      socket.write(`CONNECT ${targetAuthority} HTTP/1.1\r\nHost: ${targetAuthority}\r\n\r\n`)
    })
    let data = ''
    socket.on('data', (chunk) => {
      data += chunk.toString('utf8')
      if (data.includes('\r\n\r\n')) {
        socket.destroy()
        resolve(data)
      }
    })
    socket.on('end', () => resolve(data))
    socket.on('error', reject)
  })
}

function sendProxyHttpGet(proxyPort, targetUrl) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port: proxyPort,
        method: 'GET',
        path: targetUrl,
        headers: { host: new URL(targetUrl).host },
      },
      (res) => {
        let body = ''
        let settled = false
        res.on('data', (c) => {
          body += c.toString('utf8')
        })
        res.on('error', (err) => {
          if (!settled) {
            settled = true
            reject(err)
          }
        })
        res.on('close', () => {
          if (!settled && !res.complete) {
            settled = true
            reject(new Error('Proxy response closed prematurely'))
          }
        })
        res.on('end', () => {
          if (!settled) {
            settled = true
            resolve({ statusCode: res.statusCode ?? 0, body })
          }
        })
      }
    )
    req.on('error', reject)
    req.end()
  })
}

describe('K04 — IP-pinning SSRF guard, safeFetch, and deterministic Playwright collector', () => {
  let secretServer
  let secretPort
  let secretHitCount = 0

  let fixtureServer
  let fixturePort

  let cdnServer
  let cdnPort

  before(async () => {
    const secret = await startServer((_req, res) => {
      secretHitCount += 1
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end('TOP_SECRET_INTERNAL_DATA')
    })
    secretServer = secret.server
    secretPort = secret.port

    const cdn = await startServer((req, res) => {
      if (req.url === '/pixel.js') {
        res.writeHead(200, {
          'content-type': 'application/javascript',
          'cache-control': 'public, max-age=3600',
        })
        res.end('window.__pixelLoaded = true;')
        return
      }
      res.writeHead(404, { 'content-type': 'text/plain' })
      res.end('not found')
    })
    cdnServer = cdn.server
    cdnPort = cdn.port

    const fixture = await startServer((req, res) => {
      const urlPath = req.url ?? '/'

      if (urlPath === '/redirect-loopback') {
        res.writeHead(302, { location: `http://127.0.0.1:${secretPort}/secret` })
        res.end()
        return
      }
      if (urlPath === '/redirect-metadata') {
        res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data/' })
        res.end()
        return
      }
      if (urlPath === '/redirect-ok') {
        res.writeHead(302, { location: '/.well-known/gotchaslop-verify.txt' })
        res.end()
        return
      }
      if (urlPath === '/redirect-loop') {
        res.writeHead(302, { location: '/redirect-loop' })
        res.end()
        return
      }
      if (urlPath === '/slow') {
        setTimeout(() => {
          if (!res.destroyed) {
            res.writeHead(200, { 'content-type': 'text/plain' })
            res.end('slow')
          }
        }, 400)
        return
      }
      if (urlPath === '/large') {
        res.writeHead(200, { 'content-type': 'text/plain' })
        res.end('A'.repeat(2048))
        return
      }
      if (urlPath === '/.well-known/gotchaslop-verify.txt') {
        res.writeHead(200, { 'content-type': 'text/plain' })
        res.end('gotchaslop-site-verification=token-abc123')
        return
      }
      if (urlPath === '/status-403') {
        res.writeHead(403, { 'content-type': 'text/html' })
        res.end('<html><body><h1>403 Forbidden</h1></body></html>')
        return
      }
      if (urlPath === '/status-429') {
        res.writeHead(429, { 'content-type': 'text/html', 'retry-after': '60' })
        res.end('<html><body><h1>429 Too Many Requests</h1></body></html>')
        return
      }
      if (urlPath === '/status-401') {
        res.writeHead(401, { 'content-type': 'text/html' })
        res.end('<html><body><h1>401 Unauthorized</h1></body></html>')
        return
      }
      if (urlPath === '/captcha') {
        res.writeHead(200, { 'content-type': 'text/html' })
        res.end(`<!doctype html>
<html>
  <head><title>Just a moment...</title></head>
  <body>
    <div class="cf-turnstile" data-sitekey="0x4AAAAAA"></div>
    <p>Verify you are human before continuing.</p>
  </body>
</html>`)
        return
      }
      if (urlPath === '/dashboard') {
        res.writeHead(302, { location: '/login' })
        res.end()
        return
      }
      if (urlPath === '/login') {
        res.writeHead(200, { 'content-type': 'text/html' })
        res.end(`<!doctype html>
<html>
  <head><title>Sign in</title></head>
  <body>
    <form method="post">
      <input type="email" name="email" />
      <input type="password" name="password" />
      <button type="submit">Sign in</button>
    </form>
  </body>
</html>`)
        return
      }
      if (urlPath === '/app.js') {
        res.writeHead(200, { 'content-type': 'application/javascript' })
        res.end(`
          localStorage.setItem('theme', 'dark');
          localStorage.setItem('analytics_id', 'anon-001');
          sessionStorage.setItem('session_flag', 'active');
          //# sourceMappingURL=app.js.map
        `)
        return
      }
      if (urlPath === '/app.js.map') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ version: 3, sources: ['src/app.ts'], names: [] }))
        return
      }
      if (urlPath === '/ssrf-map.js') {
        res.writeHead(200, { 'content-type': 'application/javascript' })
        res.end(`window.__ok = true;\n//# sourceMappingURL=http://127.0.0.1:${secretPort}/secret.map`)
        return
      }
      if (urlPath === '/showcase') {
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'set-cookie': 'gs_demo=1; Path=/; SameSite=Lax',
          'x-content-type-options': 'nosniff',
        })
        res.end(`<!doctype html>
<html>
  <head>
    <title>GotchaSlop Deterministic Showcase</title>
    <meta name="gotchaslop-verify" content="token-abc123" />
    <script src="/app.js"></script>
    <script src="/ssrf-map.js"></script>
    <script src="http://${CDN_HOST}:${cdnPort}/pixel.js"></script>
  </head>
  <body>
    <main>
      <h1>Deterministic Showcase</h1>
      <img src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==" />
      <button type="button"></button>
      <p>Consistent evidence capture across runs.</p>
    </main>
  </body>
</html>`)
        return
      }
      if (urlPath === '/ok') {
        res.writeHead(200, { 'content-type': 'text/plain' })
        res.end('ALLOWED_FIXTURE_OK')
        return
      }

      res.writeHead(404, { 'content-type': 'text/plain' })
      res.end('not found')
    })
    fixtureServer = fixture.server
    fixturePort = fixture.port
  })

  after(async () => {
    await Promise.all([
      closeServer(secretServer),
      closeServer(fixtureServer),
      closeServer(cdnServer),
    ])
  })

  it('blocks direct loopback, metadata, RFC1918, file://, invalid URLs, and CONNECT tunnels with ZERO secret server hits', async () => {
    const hitsBefore = secretHitCount
    const proxy = new SsrfProxyServer()
    await proxy.start()

    try {
      const fileUrl = pathToFileURL(process.execPath).href
      const blockedTargets = [
        `http://127.0.0.1:${secretPort}/secret`,
        `http://localhost:${secretPort}/secret`,
        `http://[::1]:${secretPort}/secret`,
        'http://169.254.169.254/latest/meta-data/',
        'http://10.0.0.1/',
        fileUrl,
        'not a valid url',
      ]

      for (const target of blockedTargets) {
        const result = await collectUrl(target, { proxy, navigationTimeoutMs: 8_000 })
        assert.equal(result.status, 'blocked_by_ssrf', `Expected ${target} to fail closed`)
        assert.ok(result.blockedRequests.length > 0)
      }

      assert.match(await sendRawConnect(proxy.port, `127.0.0.1:${secretPort}`), /^HTTP\/1\.1 403 Forbidden/)
      assert.match(await sendRawConnect(proxy.port, '169.254.169.254:443'), /^HTTP\/1\.1 403 Forbidden/)
      assert.match(await sendRawConnect(proxy.port, '[::1]:443'), /^HTTP\/1\.1 403 Forbidden/)
      assert.match(await sendRawConnect(proxy.port, '[::1'), /^HTTP\/1\.1 400 Bad Request/)

      assert.equal(secretHitCount, hitsBefore)
    } finally {
      await proxy.stop()
    }
  })

  it('blocks 302 redirects from an allowlisted host to loopback and cloud metadata', async () => {
    const hitsBefore = secretHitCount
    const token = signHarnessAllowlistToken(
      [{ host: FIXTURE_HOST, ip: '127.0.0.1', port: fixturePort, expiresAt: futureExpiry() }],
      HARNESS_SECRET
    )
    const dnsLookup = async (hostname) => {
      if (hostname === FIXTURE_HOST) return [{ address: '127.0.0.1', family: 4 }]
      throw new Error(`Unexpected DNS lookup for ${hostname}`)
    }

    const proxy = new SsrfProxyServer({ dnsLookup, harnessToken: token, harnessSecret: HARNESS_SECRET })
    await proxy.start()

    try {
      const loopbackRedirect = await collectUrl(
        `http://${FIXTURE_HOST}:${fixturePort}/redirect-loopback`,
        { proxy, navigationTimeoutMs: 8_000 }
      )
      assert.equal(loopbackRedirect.status, 'blocked_by_ssrf')
      assert.ok(loopbackRedirect.blockedRequests.some((b) => b.reason === 'ipv4_loopback'))

      const metadataRedirect = await collectUrl(
        `http://${FIXTURE_HOST}:${fixturePort}/redirect-metadata`,
        { proxy, navigationTimeoutMs: 8_000 }
      )
      assert.equal(metadataRedirect.status, 'blocked_by_ssrf')
      assert.ok(metadataRedirect.blockedRequests.some((b) => b.reason === 'ipv4_link_local_metadata'))

      assert.equal(secretHitCount, hitsBefore)
    } finally {
      await proxy.stop()
    }
  })

  it('defeats TTL=0 DNS rebinding via single-lookup IP-pinning', async () => {
    const token = signHarnessAllowlistToken(
      [{ host: REBIND_HOST, ip: '127.0.0.1', port: fixturePort, expiresAt: futureExpiry() }],
      HARNESS_SECRET
    )

    let lookupCount = 0
    const rebindingDns = async (hostname) => {
      assert.equal(hostname, REBIND_HOST)
      lookupCount += 1
      if (lookupCount === 1) return [{ address: '127.0.0.1', family: 4 }]
      return [{ address: '169.254.169.254', family: 4 }]
    }

    const proxy = new SsrfProxyServer({
      dnsLookup: rebindingDns,
      harnessToken: token,
      harnessSecret: HARNESS_SECRET,
    })
    await proxy.start()

    try {
      const res1 = await sendProxyHttpGet(proxy.port, `http://${REBIND_HOST}:${fixturePort}/ok`)
      assert.equal(res1.statusCode, 200)
      assert.equal(res1.body, 'ALLOWED_FIXTURE_OK')
      assert.equal(lookupCount, 1)
      assert.equal(proxy.getAllowedConnections()[0]?.pinnedIp, '127.0.0.1')

      const res2 = await sendProxyHttpGet(proxy.port, `http://${REBIND_HOST}:${fixturePort}/ok`)
      assert.equal(res2.statusCode, 403)
      assert.equal(lookupCount, 2)
      assert.ok(
        proxy
          .getBlockedRequests()
          .some((b) => b.resolvedIp === '169.254.169.254' && b.reason === 'ipv4_link_local_metadata')
      )
    } finally {
      await proxy.stop()
    }
  })

  it('enforces per-request expiresAt mid-lifetime expiry and NODE_ENV=production disable', async () => {
    let fakeNow = 1_700_000_000_000
    const token = signHarnessAllowlistToken(
      [{ host: FIXTURE_HOST, ip: '127.0.0.1', port: fixturePort, expiresAt: fakeNow + 500 }],
      HARNESS_SECRET
    )
    const dnsLookup = async () => [{ address: '127.0.0.1', family: 4 }]

    const proxy = new SsrfProxyServer({
      dnsLookup,
      harnessToken: token,
      harnessSecret: HARNESS_SECRET,
      now: () => fakeNow,
    })
    await proxy.start()

    try {
      assert.equal(proxy.harnessStatus.valid, true)
      const okRes = await sendProxyHttpGet(proxy.port, `http://${FIXTURE_HOST}:${fixturePort}/ok`)
      assert.equal(okRes.statusCode, 200)

      // Advance clock past expiresAt mid-lifetime -> must fail closed on next request!
      fakeNow += 600
      const expiredRes = await sendProxyHttpGet(proxy.port, `http://${FIXTURE_HOST}:${fixturePort}/ok`)
      assert.equal(expiredRes.statusCode, 403)
      assert.match(expiredRes.body, /harness_token_expired/)

      // Reset clock back to valid window, then toggle NODE_ENV=production -> must still fail closed!
      fakeNow -= 600
      const prevEnv = process.env.NODE_ENV
      process.env.NODE_ENV = 'production'
      try {
        const prodRes = await sendProxyHttpGet(proxy.port, `http://${FIXTURE_HOST}:${fixturePort}/ok`)
        assert.equal(prodRes.statusCode, 403)
      } finally {
        if (prevEnv === undefined) delete process.env.NODE_ENV
        else process.env.NODE_ENV = prevEnv
      }
    } finally {
      await proxy.stop()
    }
  })

  it('omits TLS servername when target hostname is an IP literal and sets it for DNS hostnames', () => {
    const dummySocket = new net.Socket()
    const v4Opts = buildTlsConnectOptions(
      {
        protocol: 'https:',
        hostname: '93.184.216.34',
        port: 443,
        pinnedIp: '93.184.216.34',
        pinnedFamily: 4,
        connectTimeoutMs: 5_000,
      },
      dummySocket
    )
    assert.equal('servername' in v4Opts, false)
    assert.equal(v4Opts.host, '93.184.216.34')
    assert.equal(typeof v4Opts.checkServerIdentity, 'function')
    const ipMismatchErr = v4Opts.checkServerIdentity('localhost', {
      subject: { CN: 'localhost' },
      subjectaltname: 'DNS:localhost',
    })
    assert.ok(ipMismatchErr instanceof Error)
    assert.equal(
      v4Opts.checkServerIdentity('localhost', {
        subject: { CN: '93.184.216.34' },
        subjectaltname: 'IP Address:93.184.216.34',
      }),
      undefined
    )

    const v6Opts = buildTlsConnectOptions(
      {
        protocol: 'https:',
        hostname: '2606:2800:220:1:248:1893:25c8:1946',
        port: 443,
        pinnedIp: '2606:2800:220:1:248:1893:25c8:1946',
        pinnedFamily: 6,
        connectTimeoutMs: 5_000,
      },
      dummySocket
    )
    assert.equal('servername' in v6Opts, false)
    assert.equal(v6Opts.host, '2606:2800:220:1:248:1893:25c8:1946')

    const hostOpts = buildTlsConnectOptions(
      {
        protocol: 'https:',
        hostname: 'example.com',
        port: 443,
        pinnedIp: '93.184.216.34',
        pinnedFamily: 4,
        connectTimeoutMs: 5_000,
      },
      dummySocket
    )
    assert.equal(hostOpts.servername, 'example.com')
    dummySocket.destroy()
  })

  it('safeFetch enforces SSRF guard across redirects, bounded timeouts, redirect limits, and body limits', async () => {
    const token = signHarnessAllowlistToken(
      [{ host: FIXTURE_HOST, ip: '127.0.0.1', port: fixturePort, expiresAt: futureExpiry() }],
      HARNESS_SECRET
    )
    const dnsLookup = async (hostname) => {
      if (hostname === FIXTURE_HOST) return [{ address: '127.0.0.1', family: 4 }]
      throw new Error(`Unexpected DNS lookup: ${hostname}`)
    }
    const fetchOpts = { dnsLookup, harnessToken: token, harnessSecret: HARNESS_SECRET }

    const wellKnown = await safeFetch(
      `http://${FIXTURE_HOST}:${fixturePort}/.well-known/gotchaslop-verify.txt`,
      fetchOpts
    )
    assert.equal(wellKnown.status, 200)
    assert.equal(wellKnown.pinnedIp, '127.0.0.1')
    assert.match(wellKnown.body, /gotchaslop-site-verification=token-abc123/)

    const redirected = await safeFetch(`http://${FIXTURE_HOST}:${fixturePort}/redirect-ok`, fetchOpts)
    assert.equal(redirected.status, 200)
    assert.equal(redirected.redirectCount, 1)
    assert.match(redirected.finalUrl, /\/\.well-known\/gotchaslop-verify\.txt$/)

    await assert.rejects(
      () => safeFetch(`http://127.0.0.1:${secretPort}/secret`, fetchOpts),
      (err) => err instanceof SsrfBlockedError && err.reason === 'ipv4_loopback'
    )
    await assert.rejects(
      () => safeFetch('http://169.254.169.254/latest/meta-data/', fetchOpts),
      (err) => err instanceof SsrfBlockedError && err.reason === 'ipv4_link_local_metadata'
    )
    await assert.rejects(
      () => safeFetch('file:///etc/passwd', fetchOpts),
      (err) => err instanceof SsrfBlockedError && err.reason === 'disallowed_scheme:file:'
    )
    await assert.rejects(
      () => safeFetch(`http://${FIXTURE_HOST}:${fixturePort}/redirect-loopback`, fetchOpts),
      (err) => err instanceof SsrfBlockedError && err.reason === 'ipv4_loopback'
    )
    await assert.rejects(
      () => safeFetch(`http://${FIXTURE_HOST}:${fixturePort}/redirect-metadata`, fetchOpts),
      (err) => err instanceof SsrfBlockedError && err.reason === 'ipv4_link_local_metadata'
    )
    await assert.rejects(
      () => safeFetch(`http://${FIXTURE_HOST}:${fixturePort}/redirect-loop`, { ...fetchOpts, maxRedirects: 2 }),
      /maximum redirect limit/i
    )
    await assert.rejects(
      () => safeFetch(`http://${FIXTURE_HOST}:${fixturePort}/slow`, { ...fetchOpts, timeoutMs: 50 }),
      /timed out/i
    )
    await assert.rejects(
      () => safeFetch(`http://${FIXTURE_HOST}:${fixturePort}/large`, { ...fetchOpts, maxBodyBytes: 512 }),
      /exceeded 512 byte limit/i
    )
  })

  it('halts cleanly with incomplete_blocked_by_control on 403, 429, 401, CAPTCHA, and login walls', async () => {
    const token = signHarnessAllowlistToken(
      [{ host: FIXTURE_HOST, ip: '127.0.0.1', port: fixturePort, expiresAt: futureExpiry() }],
      HARNESS_SECRET
    )
    const dnsLookup = async () => [{ address: '127.0.0.1', family: 4 }]
    const proxy = new SsrfProxyServer({ dnsLookup, harnessToken: token, harnessSecret: HARNESS_SECRET })
    await proxy.start()

    try {
      const r403 = await collectUrl(`http://${FIXTURE_HOST}:${fixturePort}/status-403`, { proxy })
      assert.equal(r403.status, 'incomplete_blocked_by_control')
      assert.equal(r403.controlReason, 'http_403')

      const r429 = await collectUrl(`http://${FIXTURE_HOST}:${fixturePort}/status-429`, { proxy })
      assert.equal(r429.status, 'incomplete_blocked_by_control')
      assert.equal(r429.controlReason, 'http_429')

      const r401 = await collectUrl(`http://${FIXTURE_HOST}:${fixturePort}/status-401`, { proxy })
      assert.equal(r401.status, 'incomplete_blocked_by_control')
      assert.equal(r401.controlReason, 'login_wall')

      const rCaptcha = await collectUrl(`http://${FIXTURE_HOST}:${fixturePort}/captcha`, { proxy })
      assert.equal(rCaptcha.status, 'incomplete_blocked_by_control')
      assert.equal(rCaptcha.controlReason, 'captcha_challenge')

      const rLogin = await collectUrl(`http://${FIXTURE_HOST}:${fixturePort}/dashboard`, { proxy })
      assert.equal(rLogin.status, 'incomplete_blocked_by_control')
      assert.equal(rLogin.controlReason, 'login_wall')
    } finally {
      await proxy.stop()
    }
  })

  it('captures JS/.map chunks, storage, cookies, third-party requests, axe-core violations, and byte-identical JSON', async () => {
    const hitsBefore = secretHitCount
    const token = signHarnessAllowlistToken(
      [
        { host: FIXTURE_HOST, ip: '127.0.0.1', port: fixturePort, expiresAt: futureExpiry() },
        { host: CDN_HOST, ip: '127.0.0.1', port: cdnPort, expiresAt: futureExpiry() },
      ],
      HARNESS_SECRET
    )
    const dnsLookup = async (hostname) => {
      if (hostname === FIXTURE_HOST || hostname === CDN_HOST) {
        return [{ address: '127.0.0.1', family: 4 }]
      }
      throw new Error(`Unexpected DNS lookup for ${hostname}`)
    }

    const proxy = new SsrfProxyServer({ dnsLookup, harnessToken: token, harnessSecret: HARNESS_SECRET })
    await proxy.start()

    try {
      const target = `http://${FIXTURE_HOST}:${fixturePort}/showcase`
      const run1 = await collectUrl(target, { proxy })
      const run2 = await collectUrl(target, { proxy })

      assert.equal(run1.status, 'ok')
      assert.equal(run1.title, 'GotchaSlop Deterministic Showcase')
      assert.ok(run1.renderedHtml && run1.renderedHtml.includes('GotchaSlop Deterministic Showcase'))
      assert.equal(run1.localStorage.theme, 'dark')
      assert.equal(run1.sessionStorage.session_flag, 'active')
      assert.ok(run1.cookies.some((c) => c.name === 'gs_demo' && c.value === '1'))
      assert.ok(run1.scriptChunks.some((c) => c.url.endsWith('/app.js') && c.body.includes('localStorage')))
      assert.ok(run1.sourceMapUrls.includes(`http://${FIXTURE_HOST}:${fixturePort}/app.js.map`))
      assert.ok(
        run1.sourceMapChunks.some((m) => m.url.endsWith('/app.js.map') && m.body.includes('src/app.ts'))
      )
      assert.ok(
        run1.blockedRequests.some((b) => b.reason === 'ipv4_loopback' && b.url.includes('secret.map')),
        'SSRF sourceMappingURL probe must be blocked and logged'
      )
      assert.ok(
        run1.thirdPartyRequests.some(
          (r) => r.url === `http://${CDN_HOST}:${cdnPort}/pixel.js` && r.status === 200
        )
      )
      assert.ok(run1.axeFindings.length > 0, 'Expected axe-core violations on showcase fixture')
      const axeRuleIds = run1.axeFindings.map((f) => f.id)
      assert.ok(
        axeRuleIds.includes('image-alt') || axeRuleIds.includes('button-name') || axeRuleIds.includes('html-has-lang'),
        `Expected accessibility violation, got: ${axeRuleIds.join(', ')}`
      )
      assert.equal(secretHitCount, hitsBefore)

      const json1 = serializeEvidenceDeterministically(run1)
      const json2 = serializeEvidenceDeterministically(run2)
      assert.equal(json1, json2, 'Consecutive collector runs must yield byte-identical JSON')
    } finally {
      await proxy.stop()
    }
  })

  it('strips Authorization/Cookie headers on cross-origin redirects, rejects premature closes, and handles proxy/tunnel errors', async () => {
    const crossOriginServer = await startServer((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ auth: req.headers.authorization ?? null, cookie: req.headers.cookie ?? null }))
    })
    const authServer = await startServer((req, res) => {
      if (req.url === '/to-cdn') {
        res.writeHead(302, { location: `http://${CDN_HOST}:${crossOriginServer.port}/echo-headers` })
        res.end()
        return
      }
      if (req.url === '/premature-close') {
        res.writeHead(200, { 'content-length': '100', 'content-type': 'text/plain' })
        res.write('partial', () => {
          setTimeout(() => {
            res.socket?.destroy()
          }, 15)
        })
        return
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ auth: req.headers.authorization ?? null, cookie: req.headers.cookie ?? null }))
    })
    const unusedServer = await startServer((_req, res) => res.end())
    const closedPort = unusedServer.port
    await closeServer(unusedServer.server)

    const token = signHarnessAllowlistToken(
      [
        { host: FIXTURE_HOST, ip: '127.0.0.1', port: authServer.port, expiresAt: futureExpiry() },
        { host: FIXTURE_HOST, ip: '127.0.0.1', port: closedPort, expiresAt: futureExpiry() },
        { host: CDN_HOST, ip: '127.0.0.1', port: crossOriginServer.port, expiresAt: futureExpiry() },
      ],
      HARNESS_SECRET
    )
    const dnsLookup = async (hostname) => {
      if (hostname === FIXTURE_HOST || hostname === CDN_HOST) {
        return [{ address: '127.0.0.1', family: 4 }]
      }
      throw new Error(`Unexpected DNS failure for ${hostname}`)
    }

    const proxy = new SsrfProxyServer({
      dnsLookup,
      harnessToken: token,
      harnessSecret: HARNESS_SECRET,
    })
    await proxy.start()

    try {
      const fetchOpts = {
        dnsLookup,
        harnessToken: token,
        harnessSecret: HARNESS_SECRET,
        headers: {
          Authorization: 'Bearer secret-token',
          Cookie: 'sid=secret-cookie',
          'X-Trace': 'keep-me',
        },
      }
      const crossRes = await safeFetch(`http://${FIXTURE_HOST}:${authServer.port}/to-cdn`, fetchOpts)
      assert.equal(crossRes.status, 200)
      const parsedCross = JSON.parse(crossRes.body)
      assert.equal(parsedCross.auth, null)
      assert.equal(parsedCross.cookie, null)

      const sameRes = await safeFetch(`http://${FIXTURE_HOST}:${authServer.port}/same`, fetchOpts)
      const parsedSame = JSON.parse(sameRes.body)
      assert.equal(parsedSame.auth, 'Bearer secret-token')
      assert.equal(parsedSame.cookie, 'sid=secret-cookie')

      await assert.rejects(
        () => safeFetch(`http://${FIXTURE_HOST}:${authServer.port}/premature-close`, fetchOpts),
        /aborted|closed prematurely/i
      )

      const http502 = await sendProxyHttpGet(proxy.port, `http://${FIXTURE_HOST}:${closedPort}/fail`)
      assert.equal(http502.statusCode, 502)

      await assert.rejects(() =>
        sendProxyHttpGet(proxy.port, `http://${FIXTURE_HOST}:${authServer.port}/premature-close`)
      )
      const proxyAlive = await sendProxyHttpGet(proxy.port, `http://${FIXTURE_HOST}:${authServer.port}/same`)
      assert.equal(proxyAlive.statusCode, 200)

      const connect502 = await sendRawConnect(proxy.port, `${FIXTURE_HOST}:${closedPort}`)
      assert.match(connect502, /^HTTP\/1\.1 502 Bad Gateway/)

      const pinnedSocket = createPinnedConnection({
        protocol: 'http:',
        hostname: FIXTURE_HOST,
        port: authServer.port,
        pinnedIp: '127.0.0.1',
        pinnedFamily: 4,
        connectTimeoutMs: 50,
      })
      const timeoutErr = await new Promise((resolve) => {
        pinnedSocket.on('error', resolve)
        pinnedSocket.emit('timeout')
      })
      assert.match(timeoutErr.message, /timed out/i)

      const chunks = []
      const sourceMapUrls = new Set()
      await captureScriptResponse({
        res: {
          status: () => 200,
          body: async () => Buffer.from('€€€€', 'utf8'),
          headers: () => ({ 'content-type': 'application/javascript' }),
          url: () => 'https://example.com/multi.js',
        },
        maxChunkBytes: 6,
        scriptChunks: chunks,
        sourceMapUrls,
      })
      assert.equal(chunks.length, 1)
      assert.equal(chunks[0].body, '€€')
    } finally {
      await proxy.stop()
      await Promise.all([closeServer(authServer.server), closeServer(crossOriginServer.server)])
    }
  })
})
