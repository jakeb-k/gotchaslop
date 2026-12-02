import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { after, before, describe, it } from 'node:test';
import { pathToFileURL } from 'node:url';
import {
  collectUrl,
  serializeEvidenceDeterministically,
} from '../src/collector.js';
import {
  type DnsLookupFn,
  isPublicIp,
  signHarnessAllowlistToken,
  SsrfProxyServer,
} from '../src/ssrf-proxy.js';

const HARNESS_SECRET = 'gotchaslop-k04-test-harness-secret-2026';
const FIXTURE_HOST = 'fixture.gotchaslop.test';
const CDN_HOST = 'cdn.gotchaslop.test';
const REBIND_HOST = 'rebind.gotchaslop.test';

async function startServer(
  handler: http.RequestListener,
  host: string = '127.0.0.1',
): Promise<{ server: http.Server; port: number }> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });
  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to obtain ephemeral port');
  }
  return { server, port: addr.port };
}

async function closeServer(server: http.Server): Promise<void> {
  await new Promise<void>((resolve) => server.close(() => resolve()));
}

function sendRawConnect(proxyPort: number, targetAuthority: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: '127.0.0.1', port: proxyPort }, () => {
      socket.write(
        `CONNECT ${targetAuthority} HTTP/1.1\r\nHost: ${targetAuthority}\r\n\r\n`,
      );
    });
    let data = '';
    socket.on('data', (chunk) => {
      data += chunk.toString('utf8');
      if (data.includes('\r\n\r\n')) {
        socket.destroy();
        resolve(data);
      }
    });
    socket.on('end', () => resolve(data));
    socket.on('error', reject);
  });
}

function sendProxyHttpGet(proxyPort: number, targetUrl: string): Promise<{ statusCode: number; body: string }> {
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
        let body = '';
        res.on('data', (c) => {
          body += c.toString('utf8');
        });
        res.on('end', () => {
          resolve({ statusCode: res.statusCode ?? 0, body });
        });
      },
    );
    req.on('error', reject);
    req.end();
  });
}

describe('K04 — IP-pinning SSRF egress proxy & deterministic Playwright collector', () => {
  let secretServer: http.Server;
  let secretPort: number;
  let secretHitCount = 0;

  let fixtureServer: http.Server;
  let fixturePort: number;

  let cdnServer: http.Server;
  let cdnPort: number;

  before(async () => {
    // 1. Secret internal service on 127.0.0.1 (must NEVER receive requests!)
    const secret = await startServer((_req, res) => {
      secretHitCount += 1;
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('TOP_SECRET_INTERNAL_DATA');
    });
    secretServer = secret.server;
    secretPort = secret.port;

    // 2. Third-party CDN fixture server (simulates public third-party subresource)
    const cdn = await startServer((req, res) => {
      if (req.url === '/pixel.js') {
        res.writeHead(200, {
          'content-type': 'application/javascript',
          'cache-control': 'public, max-age=3600',
        });
        res.end('window.__pixelLoaded = true;');
        return;
      }
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('not found');
    });
    cdnServer = cdn.server;
    cdnPort = cdn.port;

    // 3. Main fixture server (redirectors, control-stop pages, deterministic showcase)
    const fixture = await startServer((req, res) => {
      const urlPath = req.url ?? '/';

      if (urlPath === '/redirect-loopback') {
        res.writeHead(302, { location: `http://127.0.0.1:${secretPort}/secret` });
        res.end();
        return;
      }

      if (urlPath === '/redirect-metadata') {
        res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data/' });
        res.end();
        return;
      }

      if (urlPath === '/status-403') {
        res.writeHead(403, { 'content-type': 'text/html' });
        res.end('<html><body><h1>403 Forbidden by WAF</h1></body></html>');
        return;
      }

      if (urlPath === '/status-429') {
        res.writeHead(429, { 'content-type': 'text/html', 'retry-after': '60' });
        res.end('<html><body><h1>429 Too Many Requests</h1></body></html>');
        return;
      }

      if (urlPath === '/captcha') {
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end(`<!doctype html>
<html>
  <head><title>Just a moment...</title></head>
  <body>
    <div class="cf-turnstile" data-sitekey="0x4AAAAAA"></div>
    <p>Verify you are human before continuing.</p>
  </body>
</html>`);
        return;
      }

      if (urlPath === '/dashboard') {
        res.writeHead(302, { location: '/login' });
        res.end();
        return;
      }

      if (urlPath === '/login') {
        res.writeHead(200, { 'content-type': 'text/html' });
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
</html>`);
        return;
      }

      if (urlPath === '/app.js') {
        res.writeHead(200, { 'content-type': 'application/javascript' });
        res.end(`
          localStorage.setItem('theme', 'dark');
          localStorage.setItem('analytics_id', 'anon-001');
          sessionStorage.setItem('session_flag', 'active');
        `);
        return;
      }

      if (urlPath === '/showcase') {
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'set-cookie': 'gs_demo=1; Path=/; SameSite=Lax',
          'x-content-type-options': 'nosniff',
        });
        res.end(`<!doctype html>
<html>
  <head>
    <title>GotchaSlop Deterministic Showcase</title>
    <script src="/app.js"></script>
    <script src="http://${CDN_HOST}:${cdnPort}/pixel.js"></script>
  </head>
  <body>
    <h1>Deterministic Showcase</h1>
    <p>Consistent evidence capture across runs.</p>
  </body>
</html>`);
        return;
      }

      if (urlPath === '/ok') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('ALLOWED_FIXTURE_OK');
        return;
      }

      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('not found');
    });
    fixtureServer = fixture.server;
    fixturePort = fixture.port;
  });

  after(async () => {
    await Promise.all([
      closeServer(secretServer),
      closeServer(fixtureServer),
      closeServer(cdnServer),
    ]);
  });

  it('rejects all non-public IPv4, IPv6, and IPv4-mapped IPv6 ranges in IP policy', () => {
    const blockedIps = [
      '127.0.0.1',
      '127.255.255.254',
      '10.0.0.1',
      '172.16.0.1',
      '172.31.255.254',
      '192.168.1.1',
      '169.254.169.254',
      '0.0.0.0',
      '100.64.0.1',
      '224.0.0.1',
      '240.0.0.1',
      '255.255.255.255',
      '::1',
      '::',
      'fe80::1',
      'fc00::1',
      'fd12:3456:789a::1',
      'ff02::1',
      '::ffff:127.0.0.1',
      '::ffff:169.254.169.254',
      '::ffff:10.0.0.1',
      '::ffff:7f00:1',
      '64:ff9b::127.0.0.1',
    ];

    for (const ip of blockedIps) {
      const res = isPublicIp(ip);
      assert.equal(res.allowed, false, `Expected ${ip} to be blocked`);
      assert.ok(res.reason, `Expected block reason for ${ip}`);
    }

    const publicIps = ['93.184.216.34', '1.1.1.1', '8.8.8.8', '2606:2800:220:1:248:1893:25c8:1946'];
    for (const ip of publicIps) {
      const res = isPublicIp(ip);
      assert.equal(res.allowed, true, `Expected ${ip} to be allowed`);
    }
  });

  it('blocks direct Chromium navigations to loopback, IPv6 loopback, metadata, RFC1918, and file:// with ZERO secret server hits', async () => {
    const hitsBefore = secretHitCount;
    const proxy = new SsrfProxyServer();
    await proxy.start();

    try {
      const fileUrl = pathToFileURL(process.execPath).href;
      const blockedTargets = [
        `http://127.0.0.1:${secretPort}/secret`,
        `http://localhost:${secretPort}/secret`,
        `http://[::1]:${secretPort}/secret`,
        'http://169.254.169.254/latest/meta-data/',
        'http://10.0.0.1/',
        fileUrl,
      ];

      for (const target of blockedTargets) {
        const result = await collectUrl(target, { proxy, navigationTimeoutMs: 8_000 });
        assert.equal(
          result.status,
          'blocked_by_ssrf',
          `Expected ${target} to fail closed with blocked_by_ssrf, got ${result.status} (${result.errorMessage ?? ''})`,
        );
        assert.ok(
          result.blockedRequests.length > 0,
          `Expected blockedRequests to record rejection for ${target}`,
        );
      }

      // Also verify HTTPS CONNECT tunnel rejects private/loopback/metadata targets
      const connectLoopback = await sendRawConnect(proxy.port, `127.0.0.1:${secretPort}`);
      assert.match(connectLoopback, /^HTTP\/1\.1 403 Forbidden/);

      const connectMetadata = await sendRawConnect(proxy.port, '169.254.169.254:443');
      assert.match(connectMetadata, /^HTTP\/1\.1 403 Forbidden/);

      // Secret internal server must have received ZERO requests
      assert.equal(secretHitCount, hitsBefore, 'Secret internal server must receive 0 requests');
    } finally {
      await proxy.stop();
    }
  });

  it('blocks 302 redirects from an HMAC-allowed fixture host to loopback and cloud metadata', async () => {
    const hitsBefore = secretHitCount;
    const token = signHarnessAllowlistToken(
      [{ host: FIXTURE_HOST, ip: '127.0.0.1', port: fixturePort }],
      HARNESS_SECRET,
    );

    const dnsLookup: DnsLookupFn = async (hostname) => {
      if (hostname === FIXTURE_HOST) {
        return [{ address: '127.0.0.1', family: 4 }];
      }
      throw new Error(`Unexpected DNS lookup for ${hostname}`);
    };

    const proxy = new SsrfProxyServer({
      dnsLookup,
      harnessToken: token,
      harnessSecret: HARNESS_SECRET,
    });
    await proxy.start();

    try {
      const loopbackRedirect = await collectUrl(
        `http://${FIXTURE_HOST}:${fixturePort}/redirect-loopback`,
        { proxy, navigationTimeoutMs: 8_000 },
      );
      assert.equal(loopbackRedirect.status, 'blocked_by_ssrf');
      assert.ok(
        loopbackRedirect.blockedRequests.some((b) => b.reason === 'ipv4_loopback'),
        'Expected ipv4_loopback block on redirect',
      );

      const metadataRedirect = await collectUrl(
        `http://${FIXTURE_HOST}:${fixturePort}/redirect-metadata`,
        { proxy, navigationTimeoutMs: 8_000 },
      );
      assert.equal(metadataRedirect.status, 'blocked_by_ssrf');
      assert.ok(
        metadataRedirect.blockedRequests.some((b) => b.reason === 'ipv4_link_local_metadata'),
        'Expected ipv4_link_local_metadata block on redirect',
      );

      assert.equal(secretHitCount, hitsBefore, 'Secret internal server must receive 0 requests');
    } finally {
      await proxy.stop();
    }
  });

  it('defeats TTL=0 DNS rebinding via single-lookup IP-pinning', async () => {
    const token = signHarnessAllowlistToken(
      [{ host: REBIND_HOST, ip: '127.0.0.1', port: fixturePort }],
      HARNESS_SECRET,
    );

    let lookupCount = 0;
    const rebindingDns: DnsLookupFn = async (hostname) => {
      assert.equal(hostname, REBIND_HOST);
      lookupCount += 1;
      if (lookupCount === 1) {
        // 1st lookup returns the allowed fixture IP
        return [{ address: '127.0.0.1', family: 4 }];
      }
      // 2nd lookup simulates TTL=0 rebind to cloud metadata IP
      return [{ address: '169.254.169.254', family: 4 }];
    };

    const proxy = new SsrfProxyServer({
      dnsLookup: rebindingDns,
      harnessToken: token,
      harnessSecret: HARNESS_SECRET,
    });
    await proxy.start();

    try {
      // Request 1: proxy must call DNS ONCE and pin directly to 127.0.0.1 (never triggering lookup #2)
      const res1 = await sendProxyHttpGet(
        proxy.port,
        `http://${REBIND_HOST}:${fixturePort}/ok`,
      );
      assert.equal(res1.statusCode, 200);
      assert.equal(res1.body, 'ALLOWED_FIXTURE_OK');
      assert.equal(
        lookupCount,
        1,
        'IP-pinning proxy must resolve DNS exactly once per connection (no second OS lookup)',
      );
      assert.equal(proxy.getAllowedConnections().length, 1);
      assert.equal(proxy.getAllowedConnections()[0].pinnedIp, '127.0.0.1');

      // Request 2: TTL=0 DNS rebind now returns 169.254.169.254 -> must be blocked immediately
      const res2 = await sendProxyHttpGet(
        proxy.port,
        `http://${REBIND_HOST}:${fixturePort}/ok`,
      );
      assert.equal(res2.statusCode, 403);
      assert.equal(lookupCount, 2);
      assert.ok(
        proxy.getBlockedRequests().some(
          (b) => b.resolvedIp === '169.254.169.254' && b.reason === 'ipv4_link_local_metadata',
        ),
        'Rebound metadata IP must be blocked',
      );
    } finally {
      await proxy.stop();
    }
  });

  it('fails closed when HMAC harness allowlist token is missing, tampered, wrong secret, or expired', async () => {
    const validToken = signHarnessAllowlistToken(
      [{ host: FIXTURE_HOST, ip: '127.0.0.1', port: fixturePort }],
      HARNESS_SECRET,
    );
    const [payloadB64, sigB64] = validToken.split('.');
    const tamperedSigToken = `${payloadB64}.${sigB64.slice(0, -2)}AA`;
    const escalatedPayload = Buffer.from(
      JSON.stringify([{ host: FIXTURE_HOST, ip: '127.0.0.1', port: secretPort }]),
      'utf8',
    ).toString('base64url');
    const tamperedPayloadToken = `${escalatedPayload}.${sigB64}`;
    const expiredToken = signHarnessAllowlistToken(
      [{ host: FIXTURE_HOST, ip: '127.0.0.1', port: fixturePort, expiresAt: Date.now() - 5_000 }],
      HARNESS_SECRET,
    );

    const dnsLookup: DnsLookupFn = async () => [{ address: '127.0.0.1', family: 4 }];

    const invalidCases: Array<{ name: string; token?: string; secret?: string }> = [
      { name: 'missing token', token: undefined, secret: HARNESS_SECRET },
      { name: 'tampered signature', token: tamperedSigToken, secret: HARNESS_SECRET },
      { name: 'tampered payload', token: tamperedPayloadToken, secret: HARNESS_SECRET },
      { name: 'wrong secret', token: validToken, secret: 'wrong-secret-value-1234' },
      { name: 'expired token', token: expiredToken, secret: HARNESS_SECRET },
    ];

    for (const c of invalidCases) {
      const proxy = new SsrfProxyServer({
        dnsLookup,
        harnessToken: c.token,
        harnessSecret: c.secret,
      });
      await proxy.start();
      try {
        assert.equal(proxy.harnessStatus.valid, false, `Expected ${c.name} to fail verification`);
        const res = await sendProxyHttpGet(
          proxy.port,
          `http://${FIXTURE_HOST}:${fixturePort}/ok`,
        );
        assert.equal(res.statusCode, 403, `Expected 403 for ${c.name}`);
      } finally {
        await proxy.stop();
      }
    }
  });

  it('cleanly halts with incomplete_blocked_by_control on 403, 429, CAPTCHA, and login walls', async () => {
    const token = signHarnessAllowlistToken(
      [{ host: FIXTURE_HOST, ip: '127.0.0.1', port: fixturePort }],
      HARNESS_SECRET,
    );
    const dnsLookup: DnsLookupFn = async () => [{ address: '127.0.0.1', family: 4 }];
    const proxy = new SsrfProxyServer({
      dnsLookup,
      harnessToken: token,
      harnessSecret: HARNESS_SECRET,
    });
    await proxy.start();

    try {
      const r403 = await collectUrl(`http://${FIXTURE_HOST}:${fixturePort}/status-403`, { proxy });
      assert.equal(r403.status, 'incomplete_blocked_by_control');
      assert.equal(r403.controlReason, 'http_403');
      assert.equal(r403.statusCode, 403);

      const r429 = await collectUrl(`http://${FIXTURE_HOST}:${fixturePort}/status-429`, { proxy });
      assert.equal(r429.status, 'incomplete_blocked_by_control');
      assert.equal(r429.controlReason, 'http_429');
      assert.equal(r429.statusCode, 429);

      const rCaptcha = await collectUrl(`http://${FIXTURE_HOST}:${fixturePort}/captcha`, { proxy });
      assert.equal(rCaptcha.status, 'incomplete_blocked_by_control');
      assert.equal(rCaptcha.controlReason, 'captcha_challenge');

      const rLogin = await collectUrl(`http://${FIXTURE_HOST}:${fixturePort}/dashboard`, { proxy });
      assert.equal(rLogin.status, 'incomplete_blocked_by_control');
      assert.equal(rLogin.controlReason, 'login_wall');
    } finally {
      await proxy.stop();
    }
  });

  it('produces byte-identical deterministic normalized JSON across two consecutive collector runs', async () => {
    const token = signHarnessAllowlistToken(
      [
        { host: FIXTURE_HOST, ip: '127.0.0.1', port: fixturePort },
        { host: CDN_HOST, ip: '127.0.0.1', port: cdnPort },
      ],
      HARNESS_SECRET,
    );
    const dnsLookup: DnsLookupFn = async (hostname) => {
      if (hostname === FIXTURE_HOST || hostname === CDN_HOST) {
        return [{ address: '127.0.0.1', family: 4 }];
      }
      throw new Error(`Unexpected DNS lookup for ${hostname}`);
    };

    const proxy = new SsrfProxyServer({
      dnsLookup,
      harnessToken: token,
      harnessSecret: HARNESS_SECRET,
    });
    await proxy.start();

    try {
      const target = `http://${FIXTURE_HOST}:${fixturePort}/showcase`;
      const run1 = await collectUrl(target, { proxy });
      const run2 = await collectUrl(target, { proxy });

      assert.equal(run1.status, 'ok');
      assert.equal(run2.status, 'ok');
      assert.equal(run1.title, 'GotchaSlop Deterministic Showcase');
      assert.equal(run1.localStorage.theme, 'dark');
      assert.equal(run1.sessionStorage.session_flag, 'active');
      assert.ok(run1.cookies.some((c) => c.name === 'gs_demo' && c.value === '1'));
      assert.ok(
        run1.scriptUrls.includes(`http://${FIXTURE_HOST}:${fixturePort}/app.js`),
        'Expected first-party script URL',
      );
      assert.ok(
        run1.thirdPartyRequests.some(
          (r) => r.url === `http://${CDN_HOST}:${cdnPort}/pixel.js` && r.status === 200,
        ),
        'Expected third-party subresource capture',
      );

      const json1 = serializeEvidenceDeterministically(run1);
      const json2 = serializeEvidenceDeterministically(run2);
      assert.equal(json1, json2, 'Consecutive collector runs must yield byte-identical JSON');
    } finally {
      await proxy.stop();
    }
  });
});
