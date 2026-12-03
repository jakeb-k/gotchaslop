import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { computeSecretFingerprint, maskSecret } from '../dist/redactor/index.js'
import {
  analyzeRepository,
  detectRepoPlatform,
  loadRepoFilesFromPath,
  normalizeRepoPath,
} from '../dist/repo-analyzer/index.js'
import { assertNoBannedLegalFinalityWording } from '../dist/rules/au-poc/wording-guard.js'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)
const ENGINE_ROOT = path.resolve(__dirname, '..')
const REPO_ROOT = path.resolve(ENGINE_ROOT, '..', '..')
const DEMO_DIR = path.join(REPO_ROOT, 'demos', 'vibe-saas-broken')

const TARGET_ID = 'target-k08-vibe-saas-broken'
const SERVER_KEY = 'k08-repo-analyzer-hmac-server-key-32b'

function loadSeededDemoFiles() {
  const relPaths = [
    'package.json',
    'src/server/app.ts',
    'src/server/stripe-webhook.ts',
    'supabase/migrations/20261201000000_create_profiles.sql',
  ]
  const files = relPaths.map((relPath) => ({
    path: relPath,
    content: readFileSync(path.join(DEMO_DIR, relPath), 'utf8'),
  }))
  files.push({
    path: '.env',
    content: readFileSync(path.join(DEMO_DIR, 'env.fixture'), 'utf8'),
  })
  return files
}

describe('K08 Multi-Platform Static Repo Analyzer (SC-12 & SC-21)', () => {
  it('detects all seeded flaws in demos/vibe-saas-broken with zero raw secrets and byte-identical determinism', () => {
    const files = loadSeededDemoFiles()
    const run1 = analyzeRepository({
      targetId: TARGET_ID,
      serverKey: SERVER_KEY,
      jurisdiction: 'AU',
      files,
    })
    const run2 = analyzeRepository({
      targetId: TARGET_ID,
      serverKey: SERVER_KEY,
      jurisdiction: 'AU',
      files: [...files].reverse(),
    })

    assert.equal(
      JSON.stringify(run1),
      JSON.stringify(run2),
      'Repo analysis output must be deterministic regardless of input file order'
    )
    assert.equal(run1.platform.builder, 'lovable')
    assert.ok(run1.platform.buildersDetected.includes('lovable'))
    assert.equal(run1.platform.framework, 'node')
    assert.equal(run1.platform.hasCiWorkflows, false)
    assert.equal(run1.platform.testRunner, 'node_test')

    const ruleIds = new Set(run1.findings.map((f) => f.rule.id))
    assert.ok(ruleIds.has('repo-supabase-rls-missing'))
    assert.ok(ruleIds.has('repo-tracked-env-secrets'))
    assert.ok(ruleIds.has('repo-gitignore-missing-env'))
    assert.ok(ruleIds.has('repo-dynamic-google-fonts'))
    assert.ok(ruleIds.has('repo-missing-safe-security-headers'))
    assert.ok(ruleIds.has('repo-stripe-construct-event-raw-body'))

    const supabaseFindings = run1.findings.filter((f) => f.rule.id === 'repo-supabase-rls-missing')
    assert.equal(supabaseFindings.length, 2, 'Must flag both public.profiles and public.billing_records')

    // Zero raw secrets anywhere in serialized output
    const serialized = JSON.stringify(run1)
    const rawSecrets = [
      'sk_test_gotchaslop_synthetic_demo_000000000000',
      'whsec_gotchaslop_synthetic_demo_000000000000',
      'gotchaslop_synthetic_next_public_secret_demo',
      'gotchaslop_synthetic_sig_not_a_real_key',
      'synthetic_pass',
    ]
    for (const secret of rawSecrets) {
      assert.equal(
        serialized.includes(secret),
        false,
        `Raw secret literal leaked in RepoAnalysisResult: ${secret}`
      )
    }

    assert.ok(run1.redactedSecretCount >= 4)
    const envFinding = run1.findings.find((f) => f.rule.id === 'repo-tracked-env-secrets')
    assert.ok(envFinding)
    assert.ok(
      envFinding.secretFingerprints?.includes(
        computeSecretFingerprint(
          'sk_test_gotchaslop_synthetic_demo_000000000000',
          TARGET_ID,
          SERVER_KEY
        )
      )
    )

    assertNoBannedLegalFinalityWording(run1.findings)
  })

  it('detects firestore.rules open rules, permissive Supabase policies, and custom .env secret redaction', () => {
    const customSecret = 'my_super_secret_custom_token_99887766'
    const result = analyzeRepository({
      targetId: TARGET_ID,
      serverKey: SERVER_KEY,
      jurisdiction: 'US-CA',
      files: [
        {
          path: 'firestore.rules',
          content: `rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if true;\n    }\n  }\n}`,
        },
        {
          path: 'supabase/migrations/001_init.sql',
          content: `CREATE TABLE public.items (id uuid primary key);\nALTER TABLE public.items ENABLE ROW LEVEL SECURITY;\nCREATE POLICY "allow_all" ON public.items FOR ALL TO anon USING (true);`,
        },
        {
          path: '.env.local',
          content: `CUSTOM_INTERNAL_TOKEN=${customSecret}\nIGNORED_PLACEHOLDER=changeme\n`,
        },
        {
          path: '.gitignore',
          content: `node_modules\n.env\n.env.local\n`,
        },
      ],
    })

    const ruleIds = new Set(result.findings.map((f) => f.rule.id))
    assert.ok(ruleIds.has('repo-firebase-open-rules'))
    assert.ok(ruleIds.has('repo-supabase-rls-permissive-policy'))
    assert.ok(ruleIds.has('repo-tracked-env-secrets'))
    assert.equal(ruleIds.has('repo-supabase-rls-missing'), false)
    assert.equal(ruleIds.has('repo-gitignore-missing-env'), false)
    assert.equal(result.findings[0]?.rule.jurisdiction, 'US-CA')
    assert.equal(JSON.stringify(result).includes(customSecret), false)
    assertNoBannedLegalFinalityWording(result.findings)
  })

  it('detects Lovable, Bolt.new, v0, Replit, Cursor and flags unsafe X-Frame-Options: DENY on preview builders', () => {
    const boltNext = detectRepoPlatform([
      {
        path: 'package.json',
        content: JSON.stringify({
          dependencies: { next: '15.0.0', '@webcontainer/api': '1.0.0' },
          devDependencies: { vitest: '3.0.0' },
        }),
      },
      { path: '.bolt/config.json', content: '{}' },
      { path: '.github/workflows/ci.yml', content: 'name: CI' },
    ])
    assert.equal(boltNext.builder, 'bolt')
    assert.equal(boltNext.framework, 'nextjs')
    assert.equal(boltNext.hasCiWorkflows, true)
    assert.equal(boltNext.testRunner, 'vitest')

    const v0ReplitCursor = detectRepoPlatform([
      { path: '.replit', content: 'run = "npm start"' },
      { path: '.cursorrules', content: 'Always use TypeScript.' },
      { path: 'app/page.tsx', content: '// generated by v0.dev' },
      {
        path: 'package.json',
        content: JSON.stringify({
          dependencies: { express: '4.21.0' },
          devDependencies: { jest: '29.0.0' },
        }),
      },
    ])
    assert.deepEqual(v0ReplitCursor.buildersDetected, ['cursor', 'replit', 'v0'])
    assert.deepEqual(v0ReplitCursor.frameworksDetected, ['express'])
    assert.equal(v0ReplitCursor.testRunner, 'jest')

    const viteLovable = analyzeRepository({
      targetId: TARGET_ID,
      serverKey: SERVER_KEY,
      files: [
        {
          path: 'package.json',
          content: JSON.stringify({
            dependencies: { react: '19.0.0' },
            devDependencies: { vite: '6.0.0', 'lovable-tagger': '1.0.0', '@playwright/test': '1.50.0' },
          }),
        },
        {
          path: 'vercel.json',
          content: JSON.stringify({
            headers: [
              {
                source: '/(.*)',
                headers: [
                  { key: 'X-Frame-Options', value: 'DENY' },
                  { key: 'X-Content-Type-Options', value: 'nosniff' },
                  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
                ],
              },
            ],
          }),
        },
      ],
    })
    assert.equal(viteLovable.platform.builder, 'lovable')
    assert.equal(viteLovable.platform.framework, 'vite_react')
    assert.equal(viteLovable.platform.testRunner, 'playwright')
    const ids = new Set(viteLovable.findings.map((f) => f.rule.id))
    assert.ok(ids.has('repo-unsafe-x-frame-options-deny'))
    assert.equal(ids.has('repo-missing-safe-security-headers'), false)
  })

  it('detects Stripe constructEvent with direct JSON.parse and express.json without raw body', () => {
    const result = analyzeRepository({
      targetId: TARGET_ID,
      serverKey: SERVER_KEY,
      files: [
        {
          path: 'src/webhook-direct.ts',
          content: `stripe.webhooks.constructEvent(JSON.parse(rawBody), sig, secret)`,
        },
        {
          path: 'src/webhook-express.ts',
          content: `app.use(express.json()); app.post('/wh', (req) => stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], secret))`,
        },
        {
          path: 'src/webhook-safe.ts',
          content: `app.post('/wh-safe', express.raw({ type: 'application/json' }), (req) => stripe.webhooks.constructEvent(req.body, sig, secret))`,
        },
      ],
    })

    const stripeFindings = result.findings.filter(
      (f) => f.rule.id === 'repo-stripe-construct-event-raw-body'
    )
    assert.equal(stripeFindings.length, 2)
    assert.deepEqual(
      stripeFindings.map((f) => f.location),
      ['src/webhook-direct.ts', 'src/webhook-express.ts']
    )
  })

  it('loads local working fixture trees via localRepoPath and validates required inputs', () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'gotchaslop-k08-tree-'))
    try {
      mkdirSync(path.join(tmpDir, 'supabase', 'migrations'), { recursive: true })
      writeFileSync(
        path.join(tmpDir, 'supabase', 'migrations', '001.sql'),
        'CREATE TABLE public.accounts (id uuid primary key);\n'
      )
      writeFileSync(path.join(tmpDir, '.gitignore'), 'node_modules\n')

      const loaded = loadRepoFilesFromPath(tmpDir)
      assert.equal(loaded.length, 2)
      assert.equal(normalizeRepoPath('./supabase\\migrations\\001.sql'), 'supabase/migrations/001.sql')

      const result = analyzeRepository({
        targetId: TARGET_ID,
        serverKey: SERVER_KEY,
        localRepoPath: tmpDir,
      })
      assert.equal(result.scannedFileCount, 2)
      assert.ok(result.findings.some((f) => f.rule.id === 'repo-supabase-rls-missing'))
      assert.ok(result.findings.some((f) => f.rule.id === 'repo-gitignore-missing-env'))
    } finally {
      rmSync(tmpDir, { recursive: true, force: true })
    }

    assert.throws(() => analyzeRepository({ targetId: '', serverKey: SERVER_KEY, files: [] }))
    assert.throws(() => analyzeRepository({ targetId: TARGET_ID, serverKey: '', files: [] }))
    assert.throws(() => analyzeRepository({ targetId: TARGET_ID, serverKey: SERVER_KEY }))
    assert.throws(() => loadRepoFilesFromPath(path.join(os.tmpdir(), 'does-not-exist-k08')))
  })

  it('keeps .env.local location intact when APP_ENV=local and redacts overlapping secrets cleanly', () => {
    const result = analyzeRepository({
      targetId: TARGET_ID,
      serverKey: SERVER_KEY,
      jurisdiction: 'AU',
      files: [
        {
          path: '.env.local',
          content: 'APP_ENV=local\nA=secret1\nB=my_secret1_token\n',
        },
        {
          path: '.gitignore',
          content: '.env\n.env.local\n',
        },
      ],
    })

    const envFinding = result.findings.find((f) => f.rule.id === 'repo-tracked-env-secrets')
    assert.ok(envFinding)
    assert.equal(envFinding.location, '.env.local')
    assert.ok(envFinding.title.includes('.env.local'))
    assert.ok(envFinding.summary.includes('.env.local'))

    const snippet = envFinding.evidenceSnippet ?? ''
    assert.equal(
      snippet,
      `APP_ENV=${maskSecret('local')} ; A=${maskSecret('secret1')} ; B=${maskSecret('my_secret1_token')}`,
      'Overlapping secrets must be redacted in descending length order without partial corruption'
    )
    assert.equal(snippet.includes('secret1'), false, 'Shorter secret must be redacted from snippet')
    assert.equal(
      snippet.includes('my_secret1_token'),
      false,
      'Longer overlapping secret must be redacted from snippet'
    )
    assert.ok(
      envFinding.secretFingerprints?.includes(
        computeSecretFingerprint('secret1', TARGET_ID, SERVER_KEY)
      )
    )
    assert.ok(
      envFinding.secretFingerprints?.includes(
        computeSecretFingerprint('my_secret1_token', TARGET_ID, SERVER_KEY)
      )
    )
  })
})
