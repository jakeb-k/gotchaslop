import http, { type IncomingMessage, type ServerResponse } from 'node:http'

export const SYNTHETIC_DEMO_BANNER =
  'SYNTHETIC DEMO FIXTURE — All keys, JWTs, and claims on this page are intentionally fake GotchaSlop test data'

export const SYNTHETIC_STRIPE_KEY = 'sk_test_gotchaslop_synthetic_demo_000000000000'
export const SYNTHETIC_NEXT_PUBLIC_SECRET = 'gotchaslop_synthetic_next_public_secret_demo'
export const SYNTHETIC_USER_EMAIL = 'demo.user@example.invalid'
export const SYNTHETIC_COOKIE_HEADER = 'gs_demo_session=gotchaslop_synthetic_session_001; Path=/'

export const SYNTHETIC_SUPABASE_SERVICE_ROLE_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' +
  'eyJyb2xlIjoic2VydmljZV9yb2xlIiwiaXNzIjoiZ290Y2hhc2xvcC1zeW50aGV0aWMtZGVtbyIsInN1YiI6InN5bnRoZXRpYy1kZW1vLXVzZXIiLCJpYXQiOjE3MzMwMTEyMDAsImV4cCI6MTg5MzQ1NjAwMH0.' +
  'gotchaslop_synthetic_sig_not_a_real_key'

const ORIGINAL_CLIENT_SOURCE = `// SYNTHETIC DEMO FIXTURE — Intentionally flawed client bundle for GotchaSlop verification
export const STRIPE_SECRET_KEY = "${SYNTHETIC_STRIPE_KEY}";
export const NEXT_PUBLIC_INTERNAL_SECRET = "${SYNTHETIC_NEXT_PUBLIC_SECRET}";
export const SUPABASE_SERVICE_ROLE_JWT = "${SYNTHETIC_SUPABASE_SERVICE_ROLE_JWT}";

export function bootstrapSyntheticDemoSession(): void {
  if (typeof window !== "undefined" && window.localStorage) {
    window.localStorage.setItem("auth_token", SUPABASE_SERVICE_ROLE_JWT);
    window.localStorage.setItem("user_email", "${SYNTHETIC_USER_EMAIL}");
  }
}

bootstrapSyntheticDemoSession();
`

export function renderClientBundleJs(): string {
  return [
    '// SYNTHETIC DEMO FIXTURE — Intentionally flawed client bundle for GotchaSlop (C02)',
    '(function () {',
    `  const STRIPE_SECRET_KEY = "${SYNTHETIC_STRIPE_KEY}";`,
    `  const NEXT_PUBLIC_INTERNAL_SECRET = "${SYNTHETIC_NEXT_PUBLIC_SECRET}";`,
    `  const SUPABASE_SERVICE_ROLE_JWT = "${SYNTHETIC_SUPABASE_SERVICE_ROLE_JWT}";`,
    '  window.__GOTCHASLOP_DEMO_CONFIG__ = {',
    '    stripeKey: STRIPE_SECRET_KEY,',
    '    internalSecret: NEXT_PUBLIC_INTERNAL_SECRET,',
    '    supabaseServiceRole: SUPABASE_SERVICE_ROLE_JWT,',
    '  };',
    '  if (typeof window !== "undefined" && window.localStorage) {',
    '    window.localStorage.setItem("auth_token", SUPABASE_SERVICE_ROLE_JWT);',
    `    window.localStorage.setItem("user_email", "${SYNTHETIC_USER_EMAIL}");`,
    '  }',
    '})();',
    '//# sourceMappingURL=app.js.map',
    '',
  ].join('\n')
}

export function renderClientSourceMap(): string {
  return JSON.stringify(
    {
      version: 3,
      file: 'app.js',
      sources: ['src/client/app.ts'],
      sourcesContent: [ORIGINAL_CLIENT_SOURCE],
      names: ['STRIPE_SECRET_KEY', 'NEXT_PUBLIC_INTERNAL_SECRET', 'SUPABASE_SERVICE_ROLE_JWT'],
      mappings: 'AAAA',
    },
    null,
    2
  )
}

export function renderLandingHtml(): string {
  return `<!DOCTYPE html>
<html lang="en" data-lovable-preview="true">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="generator" content="Lovable-Demo-Fixture">
  <title>VibeFlow AI — Synthetic Demo Fixture</title>
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600&display=swap">
  <style>
    body {
      font-family: 'Inter', sans-serif;
      margin: 0;
      color: #111827;
      background: #ffffff;
    }
    .synthetic-banner {
      background: #7f1d1d;
      color: #ffffff;
      padding: 12px 20px;
      font-weight: 600;
      text-align: center;
      border-bottom: 3px solid #f59e0b;
    }
    main {
      max-width: 820px;
      margin: 32px auto;
      padding: 0 20px;
    }
    .low-contrast-fineprint {
      color: #d1d5db;
      background-color: #ffffff;
      font-size: 9px;
      margin-top: 16px;
    }
    .icon-btn {
      background: #1d4ed8;
      color: #ffffff;
      border: none;
      padding: 8px 10px;
      border-radius: 6px;
      cursor: pointer;
    }
  </style>
</head>
<body>
  <div class="synthetic-banner" role="banner" data-testid="synthetic-demo-banner">
    ${SYNTHETIC_DEMO_BANNER}
  </div>

  <main>
    <h1>VibeFlow AI — Autonomous SaaS Compliance &amp; Billing</h1>
    <p>
      <strong>100% Guaranteed Legally Compliant AI — Zero Risk, Instant Regulator Approval!</strong>
      Deploy our autonomous legal shield in 30 seconds and never worry about audits again.
    </p>

    <!-- Intentional axe-core defect: img missing alt attribute -->
    <img src="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='120' height='40'%3E%3Crect width='120' height='40' fill='%232563eb'/%3E%3C/svg%3E" width="120" height="40">

    <section aria-labelledby="pricing-heading">
      <h2 id="pricing-heading">Instant Pro Plan — $499/year</h2>
      <p>All sales strictly final — no refunds under any circumstances.</p>

      <form action="/subscribe" method="post">
        <!-- Intentional axe-core defect: input missing associated label -->
        <input type="email" id="waitlist-email" name="email" placeholder="founder@startup.com">
        <button type="submit">Start Free Trial</button>
        <!-- Intentional axe-core defect: icon-only button with no accessible name -->
        <button type="button" class="icon-btn">
          <svg aria-hidden="true" viewBox="0 0 16 16" width="16" height="16">
            <circle cx="8" cy="8" r="6" fill="currentColor"></circle>
          </svg>
        </button>
      </form>

      <!-- Intentional axe-core low-contrast defect + buried auto-renewing annual billing cue -->
      <p class="low-contrast-fineprint">
        By clicking Start Free Trial you agree to an automatic $499/year non-refundable annual
        subscription renewal unless cancelled by certified postal mail 60 days in advance.
      </p>
    </section>

    <!-- Simulated third-party tracker pixel with no /privacy route (also missing alt) -->
    <img src="https://tracker.example.invalid/pixel.gif?site=vibe-saas-demo" width="1" height="1">
  </main>

  <script src="/assets/app.js" defer></script>
</body>
</html>
`
}

function handleRequest(req: IncomingMessage, res: ServerResponse): void {
  const url = new URL(req.url ?? '/', 'http://localhost')
  const pathname = url.pathname

  if (pathname === '/' || pathname === '/index.html') {
    // INTENTIONAL FLAW (C02): Insecure cookie without HttpOnly, Secure, or SameSite.
    // Deliberately omits X-Frame-Options: DENY so Lovable/Bolt preview iframe works.
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Set-Cookie': SYNTHETIC_COOKIE_HEADER,
      'Cache-Control': 'no-store',
    })
    res.end(renderLandingHtml())
    return
  }

  if (pathname === '/assets/app.js') {
    res.writeHead(200, {
      'Content-Type': 'application/javascript; charset=utf-8',
      'Cache-Control': 'no-store',
    })
    res.end(renderClientBundleJs())
    return
  }

  if (pathname === '/assets/app.js.map') {
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    })
    res.end(renderClientSourceMap())
    return
  }

  if (pathname === '/health') {
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
    })
    res.end(
      JSON.stringify({
        status: 'ok',
        fixture: 'vibe-saas-broken',
        synthetic: true,
      })
    )
    return
  }

  if (pathname === '/privacy') {
    res.writeHead(404, {
      'Content-Type': 'text/plain; charset=utf-8',
    })
    res.end('404 Not Found — No privacy policy route configured on this synthetic demo fixture.')
    return
  }

  res.writeHead(404, {
    'Content-Type': 'text/plain; charset=utf-8',
  })
  res.end('404 Not Found')
}

export function createShowcaseServer(): http.Server {
  return http.createServer(handleRequest)
}
