/* global AbortSignal, Response */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildFixPrPlan,
  detectRegressionTestEnvironment,
  generateProposedRegressionTests,
  GitHubFixPrWriterError,
  GitHubRestFixPrWriter,
  InMemoryFixPrWriter,
} from '../dist/index.js'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)
const ENGINE_SRC_ROOT = path.resolve(__dirname, '..', 'src')

const REDACTION_CTX = {
  targetId: 'target-k09-fixpr',
  serverKey: 'k09-fixpr-hmac-redaction-key-32-bytes',
}

// Gitleaks-safe dynamically assembled secret values
const DYNAMIC_STRIPE_KEY = ['sk', 'live', 'gotchaslop_k09_987654321'].join('_')
const DYNAMIC_JWT = [
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
  'eyJyb2xlIjoic2VydmljZV9yb2xlIn0',
  'k09SignaturePayload123',
].join('.')

function makeFinding(overrides = {}) {
  const baseRule = {
    id: 'repo-missing-safe-security-headers',
    version: '1.0.0',
    sourceCitation: 'OWASP HTTP Headers Cheat Sheet',
    sourceEffectiveDate: '2026-01-01',
    jurisdiction: 'AU',
    exclusions: [],
    evidenceBoundary: 'Static repository check',
    ...(overrides.rule ?? {}),
  }
  return {
    id: `${baseRule.id}:0001`,
    classification: 'observed_fact',
    severity: 'medium',
    title: 'Sample remediation finding',
    summary: 'Sample summary',
    evidenceSnippet: 'nosniff=false',
    location: 'vercel.json',
    confidenceLevel: 'high_deterministic_ast',
    regressionRiskTier: 'low_deterministic',
    ...overrides,
    rule: baseRule,
  }
}

function collectTsFiles(dir) {
  const out = []
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry)
    if (statSync(full).isDirectory()) out.push(...collectTsFiles(full))
    else if (entry.endsWith('.ts')) out.push(full)
  }
  return out
}

describe('K09 Adaptive Regression-Test Generator (C08, C09, SC-14..16)', () => {
  it('detects Vitest, Jest, Playwright, and falls back to zero-dependency node:test (.mjs)', () => {
    const vitestEnv = detectRegressionTestEnvironment({
      files: [
        {
          path: 'package.json',
          content: JSON.stringify({ devDependencies: { vitest: '^3.0.0' } }),
        },
        { path: '.github/workflows/ci.yml', content: 'name: CI\non: push\n' },
      ],
    })
    assert.equal(vitestEnv.runner, 'vitest')
    assert.equal(vitestEnv.ciWorkflowDetected, true)

    const jestEnv = detectRegressionTestEnvironment({
      files: [
        {
          path: 'package.json',
          content: JSON.stringify({ devDependencies: { jest: '^29.7.0' } }),
        },
      ],
    })
    assert.equal(jestEnv.runner, 'jest')
    assert.equal(jestEnv.ciWorkflowDetected, false)

    const playwrightEnv = detectRegressionTestEnvironment({
      files: [
        {
          path: 'package.json',
          content: JSON.stringify({ devDependencies: { '@playwright/test': '^1.50.0' } }),
        },
        { path: '.github/workflows/e2e.yaml', content: 'name: E2E\n' },
      ],
    })
    assert.equal(playwrightEnv.runner, 'playwright')
    assert.equal(playwrightEnv.ciWorkflowDetected, true)

    const fallbackEnv = detectRegressionTestEnvironment({
      files: [
        {
          path: 'package.json',
          content: JSON.stringify({ dependencies: { react: '^19.0.0' } }),
        },
      ],
    })
    assert.equal(fallbackEnv.runner, 'node_test')
    assert.equal(fallbackEnv.detectedFromPackageJson, false)
    assert.equal(fallbackEnv.ciWorkflowDetected, false)
  })

  it('emits matching syntax for Vitest, Jest, Playwright, and zero-dependency node:test (.test.mjs)', () => {
    const finding = makeFinding({
      rule: { id: 'repo-missing-safe-security-headers' },
      location: 'vercel.json',
    })

    const vitestOut = generateProposedRegressionTests({
      finding,
      files: [{ path: 'package.json', content: JSON.stringify({ devDependencies: { vitest: '^3.0.0' } }) }],
      redactionContext: REDACTION_CTX,
    })
    assert.equal(vitestOut.proposedRegressionTests[0]?.runner, 'vitest')
    assert.match(vitestOut.proposedRegressionTests[0]?.path ?? '', /\.test\.ts$/)
    assert.match(vitestOut.proposedRegressionTests[0]?.content ?? '', /from 'vitest'/)
    assert.match(vitestOut.proposedRegressionTests[0]?.content ?? '', /nosniff/)
    assert.match(vitestOut.proposedRegressionTests[0]?.content ?? '', /strict-origin-when-cross-origin/)
    assert.match(vitestOut.proposedRegressionTests[0]?.content ?? '', /X-Frame-Options: DENY/)

    const jestOut = generateProposedRegressionTests({
      finding,
      files: [{ path: 'package.json', content: JSON.stringify({ devDependencies: { jest: '^29.7.0' } }) }],
      redactionContext: REDACTION_CTX,
    })
    assert.equal(jestOut.proposedRegressionTests[0]?.runner, 'jest')
    assert.match(jestOut.proposedRegressionTests[0]?.content ?? '', /from '@jest\/globals'/)

    const pwOut = generateProposedRegressionTests({
      finding,
      files: [{ path: 'package.json', content: JSON.stringify({ devDependencies: { '@playwright/test': '^1.50.0' } }) }],
      redactionContext: REDACTION_CTX,
    })
    assert.equal(pwOut.proposedRegressionTests[0]?.runner, 'playwright')
    assert.match(pwOut.proposedRegressionTests[0]?.path ?? '', /\.spec\.ts$/)
    assert.match(pwOut.proposedRegressionTests[0]?.content ?? '', /from '@playwright\/test'/)
    assert.match(pwOut.proposedRegressionTests[0]?.content ?? '', /not\.toBe\('DENY'\)/)

    const nodeTestOut = generateProposedRegressionTests({
      finding,
      files: [{ path: 'package.json', content: JSON.stringify({ dependencies: { express: '^5.0.0' } }) }],
      redactionContext: REDACTION_CTX,
    })
    assert.equal(nodeTestOut.proposedRegressionTests[0]?.runner, 'node_test')
    assert.match(nodeTestOut.proposedRegressionTests[0]?.path ?? '', /\.test\.mjs$/)
    assert.match(nodeTestOut.proposedRegressionTests[0]?.content ?? '', /from 'node:test'/)
    assert.match(nodeTestOut.proposedRegressionTests[0]?.content ?? '', /from 'node:assert\/strict'/)
  })

  it('generates rule-specific regression tests for .env, fonts, Stripe raw body, Supabase RLS, Firebase, and fallback rules', () => {
    const baseFiles = [{ path: 'package.json', content: JSON.stringify({ dependencies: {} }) }]

    const envTests = generateProposedRegressionTests({
      finding: makeFinding({ rule: { id: 'repo-tracked-env-secrets' }, location: '.env' }),
      files: baseFiles,
    }).proposedRegressionTests
    assert.match(envTests[0]?.content ?? '', /\.gitignore/)
    assert.match(envTests[0]?.content ?? '', /existsSync/)

    const fontTests = generateProposedRegressionTests({
      finding: makeFinding({ rule: { id: 'repo-dynamic-google-fonts' }, location: 'index.html' }),
      files: baseFiles,
    }).proposedRegressionTests
    assert.match(fontTests[0]?.content ?? '', /fonts\.googleapis\.com/)

    const stripeTests = generateProposedRegressionTests({
      finding: makeFinding({
        rule: { id: 'repo-stripe-construct-event-raw-body' },
        location: 'src/routes/webhook.ts',
      }),
      files: baseFiles,
    }).proposedRegressionTests
    assert.match(stripeTests[0]?.content ?? '', /constructEvent/)
    assert.match(stripeTests[0]?.content ?? '', /express\\\.raw/)

    const rlsTests = generateProposedRegressionTests({
      finding: makeFinding({
        rule: { id: 'repo-supabase-rls-missing' },
        location: 'supabase/migrations/001.sql#public.leads',
      }),
      files: baseFiles,
    }).proposedRegressionTests
    assert.match(rlsTests[0]?.content ?? '', /ENABLE\\s\+ROW\\s\+LEVEL\\s\+SECURITY/)

    const firebaseTests = generateProposedRegressionTests({
      finding: makeFinding({
        rule: { id: 'repo-firebase-open-rules' },
        location: 'firestore.rules',
      }),
      files: baseFiles,
    }).proposedRegressionTests
    assert.match(firebaseTests[0]?.content ?? '', /firestore\.rules/)

    const fallbackTests = generateProposedRegressionTests({
      finding: makeFinding({
        rule: { id: 'au-sec-client-secret-leak' },
        location: 'src/config.ts',
      }),
      files: baseFiles,
    }).proposedRegressionTests
    assert.match(fallbackTests[0]?.content ?? '', /au-sec-client-secret-leak/)
  })

  it('never executes npm install or child_process inside packages/audit-engine/src/remediation', () => {
    const remediationFiles = collectTsFiles(path.join(ENGINE_SRC_ROOT, 'remediation'))
    for (const file of remediationFiles) {
      const src = readFileSync(file, 'utf8')
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/\/\/[^\r\n]*/g, '')
      assert.doesNotMatch(src, /child_process|execSync|spawnSync|npm\s+install/)
    }
  })
})

describe('K09 Deterministic Fix PR Planner (C08, C09, SC-14..16)', () => {
  it('plans tracked .env sha: null deletion, .gitignore update, deploy-env parity warning, key-rotation notice, and scrubs secrets', () => {
    const plan = buildFixPrPlan({
      finding: makeFinding({
        rule: { id: 'repo-tracked-env-secrets' },
        severity: 'critical',
        title: `Tracked .env contains ${DYNAMIC_STRIPE_KEY}`,
        summary: `Found ${DYNAMIC_STRIPE_KEY} and ${DYNAMIC_JWT} in .env`,
        evidenceSnippet: `STRIPE_KEY=${DYNAMIC_STRIPE_KEY}`,
        location: '.env',
        secretFingerprints: ['fp_hmac_1'],
      }),
      files: [
        { path: '.env', content: `STRIPE_KEY=${DYNAMIC_STRIPE_KEY}\n` },
        { path: '.gitignore', content: 'node_modules\ndist\n' },
        { path: '.github/workflows/ci.yml', content: 'name: CI\n' },
        { path: 'package.json', content: JSON.stringify({ devDependencies: { vitest: '^3.0.0' } }) },
      ],
      redactionContext: REDACTION_CTX,
      extraSecretLiterals: [DYNAMIC_STRIPE_KEY, DYNAMIC_JWT],
    })

    assert.equal(plan.ciWorkflowDetected, true)
    assert.equal(plan.isDraft, false)
    assert.equal(plan.requiresKeyRotation, true)
    assert.ok(plan.deployEnvParityWarning)
    assert.ok(plan.keyRotationNotice)

    const envDelete = plan.patches.find((p) => p.path === '.env')
    assert.deepEqual(
      { path: envDelete?.path, mode: envDelete?.mode, sha: envDelete?.sha, content: envDelete?.content },
      { path: '.env', mode: 'delete', sha: null, content: null }
    )

    const gitignorePatch = plan.patches.find((p) => p.path === '.gitignore')
    assert.equal(gitignorePatch?.mode, 'upsert')
    assert.match(gitignorePatch?.content ?? '', /^\.env$/m)
    assert.match(gitignorePatch?.content ?? '', /^\.env\.\*$/m)
    assert.match(gitignorePatch?.content ?? '', /^!\.env\.example$/m)
    assert.match(gitignorePatch?.content ?? '', /^node_modules$/m)

    assert.match(plan.prBody, /Deploy Environment Parity Warning/)
    assert.match(plan.prBody, /MANDATORY KEY ROTATION GATE/)
    assert.match(plan.prBody, /high_deterministic_ast/)
    assert.match(plan.prBody, /low_deterministic/)
    assert.match(plan.prBody, /Proposed Regression Tests/)

    const serialized = JSON.stringify({
      prTitle: plan.prTitle,
      prBody: plan.prBody,
      commitMessage: plan.commitMessage,
      patches: plan.patches,
      builderPrompt: plan.builderPrompt,
    })
    assert.equal(serialized.includes(DYNAMIC_STRIPE_KEY), false)
    assert.equal(serialized.includes(DYNAMIC_JWT), false)
  })

  it('plans next/font for Next.js/v0 vs @fontsource for Vite/Lovable/Bolt/Replit', () => {
    const nextPlan = buildFixPrPlan({
      finding: makeFinding({
        rule: { id: 'repo-dynamic-google-fonts' },
        location: 'app/layout.tsx',
      }),
      files: [
        { path: 'package.json', content: JSON.stringify({ dependencies: { next: '^15.0.0' } }) },
        {
          path: 'app/layout.tsx',
          content: '<link href="https://fonts.googleapis.com/css2?family=Inter" rel="stylesheet" />\n',
        },
        { path: '.github/workflows/ci.yml', content: 'name: CI\n' },
      ],
      platform: 'v0',
      redactionContext: REDACTION_CTX,
    })
    const layoutPatch = nextPlan.patches.find((p) => p.path === 'app/layout.tsx')
    assert.ok(layoutPatch)
    assert.match(layoutPatch?.content ?? '', /next\/font\/google/)
    assert.doesNotMatch(layoutPatch?.content ?? '', /fonts\.googleapis\.com/)

    const vitePlan = buildFixPrPlan({
      finding: makeFinding({
        rule: { id: 'repo-dynamic-google-fonts' },
        location: 'index.html',
      }),
      files: [
        {
          path: 'package.json',
          content: JSON.stringify({ dependencies: { react: '^19.0.0', vite: '^6.0.0', 'lovable-tagger': '^1.0.0' } }),
        },
        {
          path: 'index.html',
          content: '<html><head><link href="https://fonts.googleapis.com/css2?family=Inter" rel="stylesheet" /></head></html>',
        },
        { path: 'src/main.tsx', content: 'import App from "./App"\n' },
        { path: '.github/workflows/ci.yml', content: 'name: CI\n' },
      ],
      redactionContext: REDACTION_CTX,
    })
    const htmlPatch = vitePlan.patches.find((p) => p.path === 'index.html')
    const mainPatch = vitePlan.patches.find((p) => p.path === 'src/main.tsx')
    assert.ok(htmlPatch)
    assert.doesNotMatch(htmlPatch?.content ?? '', /fonts\.googleapis\.com/)
    assert.ok(mainPatch)
    assert.match(mainPatch?.content ?? '', /@fontsource\/inter/)
  })

  it('plans iframe-safe security headers omitting X-Frame-Options: DENY and removes DENY if present', () => {
    const plan = buildFixPrPlan({
      finding: makeFinding({
        rule: { id: 'repo-unsafe-x-frame-options-deny' },
        location: 'vercel.json',
      }),
      files: [
        {
          path: 'vercel.json',
          content: JSON.stringify({
            headers: [
              {
                source: '/(.*)',
                headers: [{ key: 'X-Frame-Options', value: 'DENY' }],
              },
            ],
          }),
        },
        { path: '.github/workflows/ci.yml', content: 'name: CI\n' },
      ],
      platform: 'lovable',
      redactionContext: REDACTION_CTX,
    })

    const vercelPatch = plan.patches.find((p) => p.path === 'vercel.json')
    assert.ok(vercelPatch)
    assert.match(vercelPatch?.content ?? '', /X-Content-Type-Options/)
    assert.match(vercelPatch?.content ?? '', /nosniff/)
    assert.match(vercelPatch?.content ?? '', /strict-origin-when-cross-origin/)
    assert.doesNotMatch(vercelPatch?.content ?? '', /X-Frame-Options/i)
    assert.doesNotMatch(vercelPatch?.content ?? '', /"DENY"/i)
    assert.equal(plan.isDraft, false)

    // Next.js config & Express headers branches
    const nextHeadersPlan = buildFixPrPlan({
      finding: makeFinding({
        rule: { id: 'repo-missing-safe-security-headers' },
        location: 'next.config.mjs',
      }),
      files: [
        { path: 'package.json', content: JSON.stringify({ dependencies: { next: '^15.0.0' } }) },
        { path: '.github/workflows/ci.yml', content: 'name: CI\n' },
      ],
      redactionContext: REDACTION_CTX,
    })
    assert.equal(nextHeadersPlan.patches[0]?.path, 'next.config.mjs')
    assert.match(nextHeadersPlan.patches[0]?.content ?? '', /nosniff/)
    assert.doesNotMatch(nextHeadersPlan.patches[0]?.content ?? '', /X-Frame-Options/i)

    const expressHeadersPlan = buildFixPrPlan({
      finding: makeFinding({
        rule: { id: 'runtime-sec-http-headers-cors' },
        location: 'src/server/headers.ts',
      }),
      files: [
        { path: 'package.json', content: JSON.stringify({ dependencies: { express: '^5.0.0' } }) },
        { path: '.github/workflows/ci.yml', content: 'name: CI\n' },
      ],
      redactionContext: REDACTION_CTX,
    })
    assert.equal(expressHeadersPlan.patches[0]?.path, 'src/server/headers.ts')
    assert.match(expressHeadersPlan.patches[0]?.content ?? '', /X-Content-Type-Options/)
    assert.doesNotMatch(expressHeadersPlan.patches[0]?.content ?? '', /X-Frame-Options/i)
  })

  it('plans Stripe raw-body constructEvent patches for Express and Next.js App Router', () => {
    const expressPlan = buildFixPrPlan({
      finding: makeFinding({
        rule: { id: 'repo-stripe-construct-event-raw-body' },
        location: 'src/routes/stripe.ts',
        regressionRiskTier: 'medium_assisted',
      }),
      files: [
        { path: 'package.json', content: JSON.stringify({ dependencies: { express: '^5.0.0' } }) },
        { path: '.github/workflows/ci.yml', content: 'name: CI\n' },
      ],
      redactionContext: REDACTION_CTX,
    })
    assert.match(expressPlan.patches[0]?.content ?? '', /express\.raw\(\{ type: 'application\/json' \}\)/)
    assert.match(expressPlan.patches[0]?.content ?? '', /constructEvent/)

    const nextPlan = buildFixPrPlan({
      finding: makeFinding({
        rule: { id: 'repo-stripe-construct-event-raw-body' },
        location: 'app/api/webhooks/stripe/route.ts',
        regressionRiskTier: 'medium_assisted',
      }),
      files: [
        { path: 'package.json', content: JSON.stringify({ dependencies: { next: '^15.0.0' } }) },
        { path: '.github/workflows/ci.yml', content: 'name: CI\n' },
      ],
      redactionContext: REDACTION_CTX,
    })
    assert.match(nextPlan.patches[0]?.content ?? '', /await request\.text\(\)/)
    assert.match(nextPlan.patches[0]?.content ?? '', /constructEvent/)
  })

  it('forces Draft-only PRs on Supabase RLS, Firebase rules, AND whenever ciWorkflowDetected === false', () => {
    const ciPresentFiles = [
      { path: '.github/workflows/ci.yml', content: 'name: CI\n' },
      { path: 'package.json', content: JSON.stringify({ devDependencies: { vitest: '^3.0.0' } }) },
    ]

    const rlsPlan = buildFixPrPlan({
      finding: makeFinding({
        rule: { id: 'repo-supabase-rls-missing' },
        severity: 'critical',
        location: 'supabase/migrations/001.sql#public.invoices',
        regressionRiskTier: 'high_draft_manual',
      }),
      files: ciPresentFiles,
      redactionContext: REDACTION_CTX,
    })
    assert.equal(rlsPlan.isDraft, true)
    assert.match(rlsPlan.patches[0]?.content ?? '', /ALTER TABLE public\.invoices ENABLE ROW LEVEL SECURITY/)
    assert.match(rlsPlan.prBody, /Manual review required/)

    const permissiveRlsPlan = buildFixPrPlan({
      finding: makeFinding({
        rule: { id: 'repo-supabase-rls-permissive-policy' },
        severity: 'high',
        location: 'supabase/migrations/002.sql#public.orders',
        regressionRiskTier: 'high_draft_manual',
      }),
      files: ciPresentFiles,
      redactionContext: REDACTION_CTX,
    })
    assert.equal(permissiveRlsPlan.isDraft, true)
    assert.match(permissiveRlsPlan.patches[0]?.content ?? '', /DROP POLICY IF EXISTS/)

    const firebasePlan = buildFixPrPlan({
      finding: makeFinding({
        rule: { id: 'repo-firebase-open-rules' },
        severity: 'critical',
        location: 'firestore.rules',
        regressionRiskTier: 'high_draft_manual',
      }),
      files: ciPresentFiles,
      redactionContext: REDACTION_CTX,
    })
    assert.equal(firebasePlan.isDraft, true)
    assert.match(firebasePlan.patches[0]?.content ?? '', /request\.auth != null/)
    assert.match(firebasePlan.prBody, /Manual review required/)

    // Low-risk deterministic fix MUST still open as Draft when CI workflows are absent!
    const noCiPlan = buildFixPrPlan({
      finding: makeFinding({
        rule: { id: 'repo-missing-safe-security-headers' },
        location: 'vercel.json',
      }),
      files: [{ path: 'package.json', content: JSON.stringify({ dependencies: {} }) }],
      redactionContext: REDACTION_CTX,
    })
    assert.equal(noCiPlan.ciWorkflowDetected, false)
    assert.equal(noCiPlan.isDraft, true)
    assert.match(
      noCiPlan.prBody,
      /Unverified by CI — no \.github\/workflows detected; review before merging/
    )
  })
})

describe('K09 GitHubFixPrWriter (Git Data API sha: null deletions & safe error mapping)', () => {
  it('executes Git Data API sequence with sha: null deletions, AbortSignal, and token-safe errors', async () => {
    const writer = new GitHubRestFixPrWriter({
      apiBaseUrl: 'https://api.github.test',
      timeoutMs: 3000,
    })

    const validBaseCommitSha = 'a'.repeat(40)
    const calls = []
    const originalFetch = globalThis.fetch
    globalThis.fetch = async (url, init) => {
      calls.push({ url: String(url), method: init?.method ?? 'GET', body: init?.body ? JSON.parse(String(init.body)) : null, init })
      const u = String(url)
      if (u.endsWith('/git/ref/heads/main')) {
        return new Response(JSON.stringify({ object: { sha: validBaseCommitSha } }), { status: 200 })
      }
      if (u.endsWith(`/git/commits/${validBaseCommitSha}`)) {
        return new Response(JSON.stringify({ tree: { sha: 'base-tree-sha' } }), { status: 200 })
      }
      if (u.endsWith('/git/blobs')) {
        return new Response(JSON.stringify({ sha: 'new-blob-sha' }), { status: 201 })
      }
      if (u.endsWith('/git/trees')) {
        return new Response(JSON.stringify({ sha: 'new-tree-sha' }), { status: 201 })
      }
      if (u.endsWith('/git/commits')) {
        return new Response(JSON.stringify({ sha: 'new-commit-sha' }), { status: 201 })
      }
      if (u.endsWith('/git/refs')) {
        return new Response(JSON.stringify({ ref: 'refs/heads/gotchaslop/fix-env' }), { status: 201 })
      }
      if (u.endsWith('/pulls')) {
        return new Response(JSON.stringify({ html_url: 'https://github.com/acme/app/pull/42', number: 42 }), { status: 201 })
      }
      return new Response('unexpected', { status: 500 })
    }

    const secretToken = ['ghs', 'test_secret_pr_token_999'].join('_')
    try {
      const res = await writer.createFixPr({
        owner: 'acme',
        repo: 'app',
        baseBranch: 'main',
        branchName: 'gotchaslop/fix-env',
        commitMessage: 'fix: remove .env',
        prTitle: 'fix: remove tracked .env',
        prBody: 'Safe body',
        isDraft: true,
        patches: [
          { path: '.env', mode: 'delete', content: null, sha: null, description: 'Delete .env' },
          { path: '.gitignore', mode: 'upsert', content: '.env\n', sha: undefined, description: 'Ignore .env' },
        ],
        token: secretToken,
      })

      assert.equal(res.prNumber, 42)
      assert.equal(res.isDraft, true)
      assert.equal(res.commitSha, 'new-commit-sha')

      const treeCall = calls.find((c) => c.url.endsWith('/git/trees'))
      assert.deepEqual(treeCall?.body.tree, [
        { path: '.env', mode: '100644', type: 'blob', sha: null },
        { path: '.gitignore', mode: '100644', type: 'blob', sha: 'new-blob-sha' },
      ])
      const prCall = calls.find((c) => c.url.endsWith('/pulls'))
      assert.equal(prCall?.body.draft, true)
      assert.ok(calls.every((c) => c.init?.signal instanceof AbortSignal))
      assert.ok(calls.every((c) => c.init?.redirect === 'error'))

      // Verify error mapping cancels body and never leaks token or raw body
      let canceled = 0
      globalThis.fetch = async () => {
        const failRes = new Response(`raw secret leak ${secretToken}`, { status: 403 })
        const origCancel = failRes.body?.cancel.bind(failRes.body)
        if (failRes.body && origCancel) {
          failRes.body.cancel = async (...args) => {
            canceled += 1
            return origCancel(...args)
          }
        }
        return failRes
      }
      await assert.rejects(
        () =>
          writer.createFixPr({
            owner: 'acme',
            repo: 'app',
            baseBranch: 'main',
            branchName: 'gotchaslop/fix-env',
            commitMessage: 'fix',
            prTitle: 'fix',
            prBody: 'body',
            isDraft: true,
            patches: [{ path: '.env', mode: 'delete', content: null, sha: null, description: 'del' }],
            token: secretToken,
          }),
        (err) =>
          err instanceof GitHubFixPrWriterError &&
          err.code === 'github_pr_ref_failed' &&
          err.status === 403 &&
          !err.message.includes(secretToken) &&
          !err.message.includes('raw secret leak')
      )
      assert.equal(canceled, 1)
    } finally {
      globalThis.fetch = originalFetch
    }

    const memWriter = new InMemoryFixPrWriter()
    const memRes = await memWriter.createFixPr({
      owner: 'local-git',
      repo: 'vibe-saas-broken',
      baseBranch: 'main',
      branchName: 'gotchaslop/fix-headers',
      commitMessage: 'fix headers',
      prTitle: 'fix headers',
      prBody: 'body',
      isDraft: false,
      patches: [{ path: 'vercel.json', mode: 'upsert', content: '{}', sha: undefined, description: 'headers' }],
      token: secretToken,
    })
    assert.equal(memRes.prNumber, 1)
    assert.equal(JSON.stringify(memWriter.createdPrs).includes(secretToken), false)
  })

  it('executes generated node:test specs on broken fixtures (FAIL) and after applying plan.patches (PASS)', () => {
    function applyPatchesToDir(rootDir, patches) {
      for (const patch of patches) {
        const targetPath = path.join(rootDir, patch.path)
        if (patch.mode === 'delete') {
          rmSync(targetPath, { force: true })
        } else {
          mkdirSync(path.dirname(targetPath), { recursive: true })
          writeFileSync(targetPath, patch.content ?? '', 'utf8')
        }
      }
    }

    function runNodeTestFile(rootDir, relTestPath) {
      const cleanEnv = { ...process.env }
      delete cleanEnv.NODE_TEST_CONTEXT
      try {
        execFileSync(process.execPath, ['--test', relTestPath], {
          cwd: rootDir,
          env: cleanEnv,
          stdio: 'pipe',
        })
        return { passed: true }
      } catch (error) {
        return { passed: false, stderr: String(error?.stderr ?? '') }
      }
    }

    // 1. .env hygiene end-to-end execution
    const envDir = mkdtempSync(path.join(os.tmpdir(), 'gotchaslop-k09-env-'))
    try {
      const brokenEnvContent = `API_KEY=${DYNAMIC_STRIPE_KEY}\n`
      const brokenGitignore = '!.env.example\nnode_modules\n'
      writeFileSync(path.join(envDir, '.env'), brokenEnvContent, 'utf8')
      writeFileSync(path.join(envDir, '.gitignore'), brokenGitignore, 'utf8')

      const envPlan = buildFixPrPlan({
        finding: makeFinding({
          rule: { id: 'repo-tracked-env-secrets' },
          location: '.env',
        }),
        files: [
          { path: '.env', content: brokenEnvContent },
          { path: '.gitignore', content: brokenGitignore },
          { path: 'package.json', content: JSON.stringify({ dependencies: {} }) },
        ],
        redactionContext: REDACTION_CTX,
        extraSecretLiterals: [DYNAMIC_STRIPE_KEY],
      })

      // Proposed regression test MUST be included in plan.patches
      const testPatch = envPlan.patches.find((p) => p.path === envPlan.proposedRegressionTests[0]?.path)
      assert.ok(testPatch, 'proposedRegressionTests must be committed in plan.patches')

      // Write only the generated test to broken fixture -> MUST FAIL
      mkdirSync(path.join(envDir, path.dirname(testPatch.path)), { recursive: true })
      writeFileSync(path.join(envDir, testPatch.path), testPatch.content ?? '', 'utf8')
      assert.equal(runNodeTestFile(envDir, testPatch.path).passed, false)

      // Apply all plan.patches -> MUST PASS, and !.env.example must come AFTER .env.*
      applyPatchesToDir(envDir, envPlan.patches)
      assert.equal(runNodeTestFile(envDir, testPatch.path).passed, true)
      const patchedGitignore = readFileSync(path.join(envDir, '.gitignore'), 'utf8')
      const envStarPos = patchedGitignore.indexOf('.env.*')
      const envExamplePos = patchedGitignore.lastIndexOf('!.env.example')
      assert.ok(envStarPos >= 0 && envExamplePos > envStarPos, '!.env.example must follow .env.*')
    } finally {
      rmSync(envDir, { recursive: true, force: true })
    }

    // 2. vercel.json X-Frame-Options: DENY end-to-end execution
    const headersDir = mkdtempSync(path.join(os.tmpdir(), 'gotchaslop-k09-hdr-'))
    try {
      const brokenVercel = JSON.stringify(
        {
          headers: [
            {
              source: '/(.*)',
              headers: [
                { key: 'X-Content-Type-Options', value: 'nosniff' },
                { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
                { key: 'X-Frame-Options', value: 'DENY' },
              ],
            },
          ],
        },
        null,
        2
      )
      writeFileSync(path.join(headersDir, 'vercel.json'), brokenVercel, 'utf8')

      const hdrPlan = buildFixPrPlan({
        finding: makeFinding({
          rule: { id: 'repo-unsafe-x-frame-options-deny' },
          location: 'vercel.json',
        }),
        files: [
          { path: 'vercel.json', content: brokenVercel },
          { path: 'package.json', content: JSON.stringify({ dependencies: {} }) },
        ],
        redactionContext: REDACTION_CTX,
      })

      const hdrTestPatch = hdrPlan.patches.find(
        (p) => p.path === hdrPlan.proposedRegressionTests[0]?.path
      )
      assert.ok(hdrTestPatch)

      mkdirSync(path.join(headersDir, path.dirname(hdrTestPatch.path)), { recursive: true })
      writeFileSync(path.join(headersDir, hdrTestPatch.path), hdrTestPatch.content ?? '', 'utf8')
      // Broken fixture with {"key": "X-Frame-Options", "value": "DENY"} MUST FAIL
      assert.equal(runNodeTestFile(headersDir, hdrTestPatch.path).passed, false)

      // After applying plan.patches -> MUST PASS
      applyPatchesToDir(headersDir, hdrPlan.patches)
      assert.equal(runNodeTestFile(headersDir, hdrTestPatch.path).passed, true)
    } finally {
      rmSync(headersDir, { recursive: true, force: true })
    }

    // 3. repo-dynamic-google-fonts on non-HTML file (e.g. demos/vibe-saas-broken/src/server/app.ts)
    const fontsDir = mkdtempSync(path.join(os.tmpdir(), 'gotchaslop-k09-fonts-'))
    try {
      const brokenAppTs = [
        `export function renderPage() {`,
        `  return '<head><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter" /></head>'`,
        `}`,
        '',
      ].join('\n')
      mkdirSync(path.join(fontsDir, 'src', 'server'), { recursive: true })
      writeFileSync(path.join(fontsDir, 'src', 'server', 'app.ts'), brokenAppTs, 'utf8')

      const fontsPlan = buildFixPrPlan({
        finding: makeFinding({
          rule: { id: 'repo-dynamic-google-fonts' },
          location: 'src/server/app.ts',
        }),
        files: [
          { path: 'src/server/app.ts', content: brokenAppTs },
          { path: 'package.json', content: JSON.stringify({ dependencies: {} }) },
        ],
        redactionContext: REDACTION_CTX,
      })

      const fontsTestPatch = fontsPlan.patches.find(
        (p) => p.path === fontsPlan.proposedRegressionTests[0]?.path
      )
      assert.ok(fontsTestPatch)

      mkdirSync(path.join(fontsDir, path.dirname(fontsTestPatch.path)), { recursive: true })
      writeFileSync(
        path.join(fontsDir, fontsTestPatch.path),
        fontsTestPatch.content ?? '',
        'utf8'
      )
      assert.equal(runNodeTestFile(fontsDir, fontsTestPatch.path).passed, false)

      applyPatchesToDir(fontsDir, fontsPlan.patches)
      assert.equal(runNodeTestFile(fontsDir, fontsTestPatch.path).passed, true)
    } finally {
      rmSync(fontsDir, { recursive: true, force: true })
    }
  })

  it('rejects unsafe paths, workflows writes, malformed git refs, and SSRF API base URLs', async () => {
    // Reject .github/workflows/.env.prod and ../.env in buildFixPrPlan
    assert.throws(() =>
      buildFixPrPlan({
        finding: makeFinding({
          rule: { id: 'repo-tracked-env-secrets' },
          location: '.github/workflows/.env.prod',
        }),
        redactionContext: REDACTION_CTX,
      })
    )
    assert.throws(() =>
      buildFixPrPlan({
        finding: makeFinding({
          rule: { id: 'repo-tracked-env-secrets' },
          location: '../.env',
        }),
        redactionContext: REDACTION_CTX,
      })
    )
    // Reject malformed baseBranch
    for (const badRef of ['..', 'a//b', '/main', 'main/', 'main@{1}', 'main~1', 'main^2', 'bad branch']) {
      assert.throws(() =>
        buildFixPrPlan({
          finding: makeFinding({ rule: { id: 'repo-missing-safe-security-headers' } }),
          baseBranch: badRef,
          redactionContext: REDACTION_CTX,
        })
      )
    }

    // Reject SSRF / non-https / credentialed / private IP apiBaseUrl
    for (const badUrl of [
      'http://api.github.com',
      'https://user:pass@api.github.com',
      'https://api.github.com?foo=bar',
      'https://127.0.0.1',
      'https://169.254.169.254',
      'https://10.0.0.1',
      'https://[::1]',
    ]) {
      assert.throws(() => new GitHubRestFixPrWriter({ apiBaseUrl: badUrl }))
    }

    // Reject unsafe paths & bad refs in InMemoryFixPrWriter and GitHubRestFixPrWriter
    const memWriter = new InMemoryFixPrWriter()
    const restWriter = new GitHubRestFixPrWriter({ apiBaseUrl: 'https://api.github.test' })
    const baseReq = {
      owner: 'acme',
      repo: 'app',
      baseBranch: 'main',
      branchName: 'gotchaslop/fix-test',
      commitMessage: 'fix',
      prTitle: 'fix',
      prBody: 'body',
      isDraft: true,
      patches: [{ path: '.github/workflows/pwn.yml', mode: 'upsert', content: 'x', sha: undefined, description: 'x' }],
      token: ['tok', 'test'].join('_'),
    }
    await assert.rejects(() => memWriter.createFixPr(baseReq))
    await assert.rejects(() => restWriter.createFixPr(baseReq))
    await assert.rejects(() =>
      restWriter.createFixPr({
        ...baseReq,
        owner: '..',
        patches: [{ path: 'vercel.json', mode: 'upsert', content: '{}', sha: undefined, description: 'ok' }],
      })
    )
    await assert.rejects(() =>
      memWriter.createFixPr({
        ...baseReq,
        branchName: 'bad..branch',
        patches: [{ path: 'vercel.json', mode: 'upsert', content: '{}', sha: undefined, description: 'ok' }],
      })
    )
  })

  it('handles patch.content secret redaction, target paths with "certified", empty files[], non-actionable findings, malformed vercel.json, use client, and non-destructive Stripe patches', () => {
    // 1. patch.content secret verification scrubs secrets carried over from existing files
    const planWithSecretInGitignore = buildFixPrPlan({
      finding: makeFinding({
        rule: { id: 'repo-gitignore-missing-env' },
        location: '.gitignore',
      }),
      files: [
        { path: '.gitignore', content: `# leaked ${DYNAMIC_STRIPE_KEY}\nnode_modules\n` },
        { path: '.github/workflows/ci.yml', content: 'name: CI\n' },
      ],
      redactionContext: REDACTION_CTX,
      extraSecretLiterals: [DYNAMIC_STRIPE_KEY],
    })
    const giPatch = planWithSecretInGitignore.patches.find((p) => p.path === '.gitignore')
    assert.ok(giPatch?.content)
    assert.equal(giPatch.content.includes(DYNAMIC_STRIPE_KEY), false)

    // 2. Target location containing "certified" does NOT crash buildFixPrPlan or generateProposedRegressionTests
    const certifiedPlan = buildFixPrPlan({
      finding: makeFinding({
        rule: { id: 'repo-tracked-env-secrets' },
        location: 'src/certified/.env',
      }),
      files: [{ path: 'src/certified/.env', content: 'FOO=bar\n' }],
      redactionContext: REDACTION_CTX,
    })
    assert.ok(certifiedPlan.patches.some((p) => p.path === 'src/certified/.env'))

    // 3. Empty files: [] preserves PlatformDetectionResult
    const envFromPlatform = detectRegressionTestEnvironment({
      files: [],
      platform: {
        platform: 'v0',
        framework: 'nextjs',
        testRunner: 'vitest',
        hasCiWorkflows: true,
        signals: ['next'],
      },
    })
    assert.equal(envFromPlatform.runner, 'vitest')
    assert.equal(envFromPlatform.ciWorkflowDetected, true)
    assert.equal(envFromPlatform.framework, 'nextjs')

    // 4. Non-actionable finding -> canOpenPr === false
    const nonActionable = buildFixPrPlan({
      finding: makeFinding({
        rule: { id: 'au-sec-client-secret-leak' },
        classification: 'cannot_determine',
        location: 'src/config.ts',
      }),
      redactionContext: REDACTION_CTX,
    })
    assert.equal(nonActionable.canOpenPr, false)
    assert.equal(nonActionable.patches.length, 0)

    // 5. Malformed vercel.json returns empty patches instead of wiping to {}
    const malformedVercel = buildFixPrPlan({
      finding: makeFinding({
        rule: { id: 'repo-missing-safe-security-headers' },
        location: 'vercel.json',
      }),
      files: [{ path: 'vercel.json', content: '{ broken json' }],
      redactionContext: REDACTION_CTX,
    })
    assert.equal(malformedVercel.patches.length, 0)
    assert.equal(malformedVercel.canOpenPr, false)

    // 6. Next.js font patch preserves top-of-file 'use client' directive
    const useClientPlan = buildFixPrPlan({
      finding: makeFinding({
        rule: { id: 'repo-dynamic-google-fonts' },
        location: 'app/layout.tsx',
      }),
      files: [
        { path: 'package.json', content: JSON.stringify({ dependencies: { next: '^15.0.0' } }) },
        {
          path: 'app/layout.tsx',
          content: `'use client'\nexport default function Layout({ children }) { return <html><head><link href="https://fonts.googleapis.com/css2?family=Inter" /></head><body>{children}</body></html> }\n`,
        },
      ],
      redactionContext: REDACTION_CTX,
    })
    const useClientPatch = useClientPlan.patches.find((p) => p.path === 'app/layout.tsx')
    assert.ok(useClientPatch?.content?.startsWith(`'use client'\n`))

    // 7. Non-destructive Stripe patch when existing webhook handler is non-empty
    const existingStripePlan = buildFixPrPlan({
      finding: makeFinding({
        rule: { id: 'repo-stripe-construct-event-raw-body' },
        location: 'src/routes/stripe.ts',
      }),
      files: [
        { path: 'package.json', content: JSON.stringify({ dependencies: { express: '^5.0.0' } }) },
        { path: 'src/routes/stripe.ts', content: 'export const customBusinessLogic = () => 42\n' },
      ],
      redactionContext: REDACTION_CTX,
    })
    assert.equal(
      existingStripePlan.patches.some((p) => p.path === 'src/routes/stripe.ts'),
      false,
      'must not overwrite existing non-empty Stripe webhook handler'
    )
    assert.ok(
      existingStripePlan.patches.some((p) => p.path === 'src/middleware/gotchaslop-stripe-raw-body.ts')
    )
  })
})
