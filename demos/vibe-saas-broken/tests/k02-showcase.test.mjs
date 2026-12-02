import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  createShowcaseServer,
  SYNTHETIC_DEMO_BANNER,
  SYNTHETIC_NEXT_PUBLIC_SECRET,
  SYNTHETIC_STRIPE_KEY,
  SYNTHETIC_SUPABASE_SERVICE_ROLE_JWT,
  SYNTHETIC_USER_EMAIL,
} from '../dist/server/app.js'
import { handleStripeWebhookBroken } from '../dist/server/stripe-webhook.js'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)
const DEMO_ROOT = path.resolve(__dirname, '..')
const REPO_ROOT = path.resolve(DEMO_ROOT, '..', '..')
const SEED_SCRIPT = path.join(REPO_ROOT, 'infra', 'dev', 'demos', 'seed-sandbox-git.mjs')

test('K02: showcase HTTP server exposes synthetic demo banner and all seeded runtime flaws', async (t) => {
  const server = createShowcaseServer()
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise((resolve) => server.close(resolve)))

  const address = server.address()
  assert.ok(address && typeof address === 'object', 'server must bind to an ephemeral TCP port')
  const baseUrl = `http://127.0.0.1:${address.port}`

  // 1. Landing page `/`
  const homeRes = await fetch(`${baseUrl}/`)
  assert.equal(homeRes.status, 200)

  const setCookie = homeRes.headers.get('set-cookie') ?? ''
  assert.match(setCookie, /gs_demo_session=gotchaslop_synthetic_session_001/)
  assert.doesNotMatch(setCookie, /HttpOnly/i, 'seeded cookie must omit HttpOnly')
  assert.doesNotMatch(setCookie, /Secure/i, 'seeded cookie must omit Secure')
  assert.doesNotMatch(setCookie, /SameSite/i, 'seeded cookie must omit SameSite')

  const xFrameOptions = homeRes.headers.get('x-frame-options')
  assert.notEqual(
    xFrameOptions?.toUpperCase(),
    'DENY',
    'seeded Lovable/Bolt fixture must not send X-Frame-Options: DENY'
  )

  const html = await homeRes.text()
  assert.ok(html.includes(SYNTHETIC_DEMO_BANNER), 'must display prominent synthetic demo banner')
  assert.ok(html.includes('data-lovable-preview="true"'), 'must include Lovable preview marker')
  assert.ok(
    html.includes('<meta name="generator" content="Lovable-Demo-Fixture">'),
    'must include Lovable generator meta tag'
  )
  assert.ok(
    html.includes('https://fonts.googleapis.com/css2?family=Inter:wght@400;600&display=swap'),
    'must include dynamic Google Fonts stylesheet'
  )
  assert.ok(
    html.includes('https://tracker.example.invalid/pixel.gif?site=vibe-saas-demo'),
    'must include simulated third-party tracker pixel'
  )
  assert.ok(
    html.includes('100% Guaranteed Legally Compliant AI — Zero Risk, Instant Regulator Approval!'),
    'must include exaggerated AI compliance claim'
  )
  assert.ok(
    html.includes('All sales strictly final — no refunds under any circumstances.'),
    'must include missing ACL refund cue'
  )
  assert.ok(
    html.includes('automatic $499/year non-refundable annual'),
    'must include buried auto-renewing annual billing fineprint'
  )

  // Accessibility defects (axe-core targets): img without alt, email input without label, icon-only button, low contrast
  assert.match(html, /<img\s+[^>]*src="data:image\/svg\+xml[^"]*"(?![^>]*\balt=)[^>]*>/)
  assert.match(html, /<input\s+type="email"\s+id="waitlist-email"[^>]*>/)
  assert.doesNotMatch(html, /<label[^>]*for="waitlist-email"/)
  assert.match(html, /<button\s+type="button"\s+class="icon-btn">\s*<svg\s+aria-hidden="true"/)
  assert.match(html, /color:\s*#d1d5db;/)

  // 2. Missing `/privacy` route -> 404
  const privacyRes = await fetch(`${baseUrl}/privacy`)
  assert.equal(privacyRes.status, 404)

  // 3. Client bundle `/assets/app.js`
  const jsRes = await fetch(`${baseUrl}/assets/app.js`)
  assert.equal(jsRes.status, 200)
  const jsBody = await jsRes.text()
  assert.ok(jsBody.includes(SYNTHETIC_STRIPE_KEY), 'must seed synthetic sk_test_gotchaslop_ key')
  assert.ok(
    jsBody.includes('NEXT_PUBLIC_INTERNAL_SECRET') && jsBody.includes(SYNTHETIC_NEXT_PUBLIC_SECRET),
    'must seed NEXT_PUBLIC_INTERNAL_SECRET'
  )
  assert.ok(
    jsBody.includes(SYNTHETIC_SUPABASE_SERVICE_ROLE_JWT),
    'must seed synthetic Supabase service_role JWT'
  )
  assert.ok(
    jsBody.includes('window.localStorage.setItem("auth_token"'),
    'must write auth_token to window.localStorage'
  )
  assert.ok(
    jsBody.includes(`window.localStorage.setItem("user_email", "${SYNTHETIC_USER_EMAIL}")`),
    'must write email to window.localStorage'
  )
  assert.ok(
    jsBody.includes('//# sourceMappingURL=app.js.map'),
    'must reference exposed source map'
  )

  // Verify synthetic JWT structure (valid base64url header/payload + clearly fake signature)
  const jwtParts = SYNTHETIC_SUPABASE_SERVICE_ROLE_JWT.split('.')
  assert.equal(jwtParts.length, 3)
  const jwtHeader = JSON.parse(Buffer.from(jwtParts[0], 'base64url').toString('utf8'))
  const jwtPayload = JSON.parse(Buffer.from(jwtParts[1], 'base64url').toString('utf8'))
  assert.equal(jwtHeader.typ, 'JWT')
  assert.equal(jwtPayload.role, 'service_role')
  assert.equal(jwtPayload.iss, 'gotchaslop-synthetic-demo')
  assert.equal(jwtPayload.sub, 'synthetic-demo-user')
  assert.equal(jwtParts[2], 'gotchaslop_synthetic_sig_not_a_real_key')

  // 4. Exposed source map `/assets/app.js.map`
  const mapRes = await fetch(`${baseUrl}/assets/app.js.map`)
  assert.equal(mapRes.status, 200)
  const sourceMap = await mapRes.json()
  assert.equal(sourceMap.version, 3)
  assert.equal(sourceMap.file, 'app.js')
  assert.ok(
    Array.isArray(sourceMap.sourcesContent) &&
      sourceMap.sourcesContent[0].includes(SYNTHETIC_STRIPE_KEY) &&
      sourceMap.sourcesContent[0].includes(SYNTHETIC_NEXT_PUBLIC_SECRET),
    'source map must expose original synthetic source with secrets'
  )
})

test('K02: static fixture files seed missing-RLS SQL migration and Stripe raw-body bug', () => {
  const migrationSql = readFileSync(
    path.join(DEMO_ROOT, 'supabase', 'migrations', '20261201000000_create_profiles.sql'),
    'utf8'
  )
  assert.match(migrationSql, /CREATE TABLE IF NOT EXISTS public\.profiles/i)
  assert.match(migrationSql, /CREATE TABLE IF NOT EXISTS public\.billing_records/i)
  assert.doesNotMatch(
    migrationSql,
    /ALTER TABLE[\s\S]*ENABLE ROW LEVEL SECURITY/i,
    'migration must intentionally omit ENABLE ROW LEVEL SECURITY'
  )

  const webhookSource = readFileSync(
    path.join(DEMO_ROOT, 'src', 'server', 'stripe-webhook.ts'),
    'utf8'
  )
  assert.match(webhookSource, /JSON\.parse\(/)
  assert.match(webhookSource, /stripe\.webhooks\.constructEvent\(parsedBody/)

  // Verify runtime behaviour passes parsed object (not raw string) to constructEvent
  let capturedPayload = null
  const result = handleStripeWebhookBroken(
    {
      webhooks: {
        constructEvent(payload) {
          capturedPayload = payload
          return {
            id: 'evt_synthetic_001',
            type: 'checkout.session.completed',
            data: { object: {} },
          }
        },
      },
    },
    {
      rawBody: '{"id":"evt_synthetic_001","type":"checkout.session.completed"}',
      headers: { 'stripe-signature': 't=1733011200,v1=synthetic' },
    }
  )
  assert.equal(result.received, true)
  assert.equal(typeof capturedPayload, 'object')
  assert.notEqual(typeof capturedPayload, 'string')
})

test('K02: seed-sandbox-git.mjs creates disposable bare Git repo with tracked .env and enforces safety guards', () => {
  const tempOut = mkdtempSync(path.join(os.tmpdir(), 'gotchaslop-k02-git-'))

  try {
    const stdout = execFileSync(process.execPath, [SEED_SCRIPT, '--out', tempOut], {
      encoding: 'utf8',
    })
    const parsed = JSON.parse(stdout)
    const bareRepoDir = path.join(tempOut, 'vibe-saas-broken.git')
    assert.equal(parsed.status, 'seeded')
    assert.equal(path.resolve(parsed.bareRepoDir), path.resolve(bareRepoDir))

    const trackedFiles = execFileSync(
      'git',
      ['--git-dir', bareRepoDir, 'ls-tree', '-r', '--name-only', 'HEAD'],
      { encoding: 'utf8' }
    )
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)

    assert.ok(trackedFiles.includes('.env'), 'seeded sandbox repo must track .env')
    assert.ok(
      trackedFiles.includes('supabase/migrations/20261201000000_create_profiles.sql'),
      'seeded sandbox repo must track missing-RLS SQL migration'
    )
    assert.ok(
      trackedFiles.includes('src/server/stripe-webhook.ts'),
      'seeded sandbox repo must track flawed Stripe webhook handler'
    )
    assert.ok(trackedFiles.includes('package.json'), 'seeded sandbox repo must track package.json')

    const committedEnv = execFileSync(
      'git',
      ['--git-dir', bareRepoDir, 'show', 'HEAD:.env'],
      { encoding: 'utf8' }
    )
    assert.ok(committedEnv.includes(`NEXT_PUBLIC_INTERNAL_SECRET=${SYNTHETIC_NEXT_PUBLIC_SECRET}`))
    assert.ok(committedEnv.includes(`STRIPE_SECRET_KEY=${SYNTHETIC_STRIPE_KEY}`))
    assert.ok(committedEnv.includes(`SUPABASE_SERVICE_ROLE_KEY=${SYNTHETIC_SUPABASE_SERVICE_ROLE_JWT}`))

    // Safety guard: refuse pushing to github.com
    assert.throws(
      () =>
        execFileSync(
          process.execPath,
          [SEED_SCRIPT, '--out', tempOut, '--remote', 'https://github.com/jakeb-k/gotchaslop.git'],
          { encoding: 'utf8', stdio: 'pipe' }
        ),
      /non-local remote host/i
    )

    // Safety guard: refuse writing inside gotchaslop/.git
    const repoGitDir = path.join(REPO_ROOT, '.git')
    assert.throws(
      () =>
        execFileSync(process.execPath, [SEED_SCRIPT, '--out', repoGitDir], {
          encoding: 'utf8',
          stdio: 'pipe',
        }),
      /GotchaSlop's own \.git directory/i
    )
  } finally {
    rmSync(tempOut, { recursive: true, force: true })
  }
})
