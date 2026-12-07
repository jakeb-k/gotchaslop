import type { RepoFileEntry } from '../../repo-analyzer/types.js'
import {
  renderAssertFalsy,
  renderAssertTruthy,
  renderRunnerSuite,
  resolveTestExtension,
} from './runner-formatters.js'
import {
  resolveSecurityHeadersTargetFile,
  resolveStripeHandlerTargetFile,
  sanitizeRepoFileLocation,
} from './target-path-resolver.js'
import type { ProposedRegressionTest, RegressionTestEnvironment } from './types.js'

export interface RuleTemplateContext {
  ruleId: string
  location: string
  env: RegressionTestEnvironment
  files?: readonly RepoFileEntry[]
}

function buildEnvHygieneTest(ctx: RuleTemplateContext): ProposedRegressionTest {
  const { runner } = ctx.env
  const envPath = ctx.location.includes('.env') ? ctx.location : '.env'
  const ext = resolveTestExtension(runner)
  const fsImport = `import { existsSync, readFileSync } from 'node:fs'`
  const bodyLines =
    runner === 'playwright'
      ? [
          `void page`,
          `const gitignore = existsSync('.gitignore') ? readFileSync('.gitignore', 'utf8') : ''`,
          `expect(gitignore).toMatch(/(?:^|\\n)\\.env(?:\\r?\\n|$)/)`,
          `expect(gitignore).toMatch(/\\.env\\.\\*/)`,
          `expect(existsSync(${JSON.stringify(envPath)})).toBe(false)`,
        ]
      : [
          `const gitignore = existsSync('.gitignore') ? readFileSync('.gitignore', 'utf8') : ''`,
          renderAssertTruthy(runner, '/(?:^|\\n)\\.env(?:\\r?\\n|$)/.test(gitignore)', '.gitignore must ignore .env'),
          renderAssertTruthy(runner, '/\\.env\\.\\*/.test(gitignore)', '.gitignore must ignore .env.*'),
          renderAssertFalsy(runner, `existsSync(${JSON.stringify(envPath)})`, `${envPath} must not exist in tracked tree`),
        ]

  return {
    path: `tests/gotchaslop-env-hygiene${ext}`,
    runner,
    description: `Verifies ${envPath} is absent from the repository tree and .gitignore excludes .env and .env.* files.`,
    content: renderRunnerSuite({
      runner,
      imports: [fsImport],
      suiteName: 'GotchaSlop Env Hygiene Regression',
      testName: 'ignores .env files and keeps tracked .env absent',
      bodyLines,
    }),
  }
}

function buildSecurityHeadersTest(ctx: RuleTemplateContext): ProposedRegressionTest {
  const { runner } = ctx.env
  const targetFile = resolveSecurityHeadersTargetFile(ctx)
  const ext = resolveTestExtension(runner)

  if (runner === 'playwright') {
    return {
      path: `tests/gotchaslop-security-headers${ext}`,
      runner,
      description:
        'Verifies X-Content-Type-Options: nosniff and Referrer-Policy: strict-origin-when-cross-origin are set without X-Frame-Options: DENY.',
      content: renderRunnerSuite({
        runner,
        imports: [],
        suiteName: 'GotchaSlop Safe Security Headers Regression',
        testName: 'sets nosniff and Referrer-Policy while keeping preview iframes unblocked',
        bodyLines: [
          `const baseUrl = process.env.PLAYWRIGHT_BASE_URL ?? 'http://127.0.0.1:3000'`,
          `const response = await page.goto(baseUrl)`,
          `const headers = response?.headers() ?? {}`,
          `expect(headers['x-content-type-options']).toBe('nosniff')`,
          `expect(String(headers['referrer-policy'] ?? '')).toContain('strict-origin-when-cross-origin')`,
          `expect(String(headers['x-frame-options'] ?? '').toUpperCase()).not.toBe('DENY')`,
        ],
      }),
    }
  }

  return {
    path: `tests/gotchaslop-security-headers${ext}`,
    runner,
    description:
      'Verifies X-Content-Type-Options: nosniff and Referrer-Policy: strict-origin-when-cross-origin are configured without X-Frame-Options: DENY.',
    content: renderRunnerSuite({
      runner,
      imports: [`import { existsSync, readFileSync } from 'node:fs'`],
      suiteName: 'GotchaSlop Safe Security Headers Regression',
      testName: 'sets nosniff and Referrer-Policy without X-Frame-Options: DENY',
      bodyLines: [
        `const configPath = ${JSON.stringify(targetFile)}`,
        renderAssertTruthy(runner, 'existsSync(configPath)', `${targetFile} must exist`),
        `const raw = readFileSync(configPath, 'utf8')`,
        renderAssertTruthy(runner, '/nosniff/i.test(raw)', 'must configure X-Content-Type-Options: nosniff'),
        renderAssertTruthy(
          runner,
          '/strict-origin-when-cross-origin/i.test(raw)',
          'must configure Referrer-Policy: strict-origin-when-cross-origin'
        ),
        renderAssertFalsy(
          runner,
          '/x-frame-options[\\s"\':=,]+(?:value[\\s"\':=,]+)?deny/i.test(raw)',
          'must not set X-Frame-Options: DENY so preview iframes still work'
        ),
      ],
    }),
  }
}

function buildFontSelfHostingTest(ctx: RuleTemplateContext): ProposedRegressionTest {
  const { runner, framework, platform } = ctx.env
  const cleanLocation = sanitizeRepoFileLocation(ctx.location)
  const targetFile =
    cleanLocation || (framework === 'nextjs' || platform === 'v0' ? 'app/layout.tsx' : 'index.html')
  const ext = resolveTestExtension(runner)
  const expectedSelfHost =
    framework === 'nextjs' || platform === 'v0' ? 'next/font' : '@fontsource'

  const bodyLines =
    runner === 'playwright'
      ? [
          `const baseUrl = process.env.PLAYWRIGHT_BASE_URL ?? 'http://127.0.0.1:3000'`,
          `await page.goto(baseUrl)`,
          `const googleFontLinks = await page.locator('link[href*="fonts.googleapis.com"]').count()`,
          `expect(googleFontLinks).toBe(0)`,
        ]
      : [
          `const filePath = ${JSON.stringify(targetFile)}`,
          `const content = existsSync(filePath) ? readFileSync(filePath, 'utf8') : ''`,
          renderAssertTruthy(runner, 'content.length > 0', `${targetFile} must exist`),
          renderAssertFalsy(
            runner,
            '/fonts\\.googleapis\\.com/i.test(content)',
            'must not load external fonts.googleapis.com stylesheets'
          ),
          `const hasSelfHostedHint = /next\\/font|@fontsource/i.test(content) || ['src/main.tsx', 'src/main.ts', 'src/gotchaslop-fonts.ts'].some((p) => existsSync(p) && /@fontsource/i.test(readFileSync(p, 'utf8')))`,
          renderAssertTruthy(runner, 'hasSelfHostedHint', `should self-host fonts via ${expectedSelfHost}`),
        ]

  return {
    path: `tests/gotchaslop-self-hosted-fonts${ext}`,
    runner,
    description: `Verifies dynamic fonts.googleapis.com links are removed and replaced with self-hosted ${expectedSelfHost}.`,
    content: renderRunnerSuite({
      runner,
      imports: runner === 'playwright' ? [] : [`import { existsSync, readFileSync } from 'node:fs'`],
      suiteName: 'GotchaSlop Self-Hosted Fonts Regression',
      testName: 'removes dynamic fonts.googleapis.com stylesheet references',
      bodyLines,
    }),
  }
}

function buildStripeRawBodyTest(ctx: RuleTemplateContext): ProposedRegressionTest {
  const { runner } = ctx.env
  const handlerPath = resolveStripeHandlerTargetFile(ctx)
  const ext = resolveTestExtension(runner)
  const bodyLines = [
    runner === 'playwright' ? 'void page' : '',
    `const handlerPath = ${JSON.stringify(handlerPath)}`,
    renderAssertTruthy(runner, 'existsSync(handlerPath)', `${handlerPath} must exist`),
    `const source = readFileSync(handlerPath, 'utf8')`,
    renderAssertTruthy(runner, '/constructEvent\\s*\\(/.test(source)', 'must call stripe.webhooks.constructEvent'),
    renderAssertFalsy(
      runner,
      '/constructEvent\\s*\\(\\s*JSON\\.parse\\s*\\(/.test(source)',
      'must not pass JSON.parse(...) into constructEvent'
    ),
    renderAssertTruthy(
      runner,
      '/express\\.raw\\s*\\(|\\.text\\s*\\(/.test(source)',
      'must read raw body bytes before constructEvent'
    ),
  ].filter(Boolean)

  return {
    path: `tests/gotchaslop-stripe-raw-body${ext}`,
    runner,
    description: 'Verifies Stripe webhook handler passes unparsed raw request body to constructEvent before JSON parsing.',
    content: renderRunnerSuite({
      runner,
      imports: [`import { existsSync, readFileSync } from 'node:fs'`],
      suiteName: 'GotchaSlop Stripe Webhook Raw Body Regression',
      testName: 'passes raw body bytes to constructEvent before JSON parsing',
      bodyLines,
    }),
  }
}

function buildSupabaseRlsTest(ctx: RuleTemplateContext): ProposedRegressionTest {
  const { runner } = ctx.env
  const ext = resolveTestExtension(runner)
  const bodyLines = [
    runner === 'playwright' ? 'void page' : '',
    `const migrationFiles = existsSync('supabase/migrations') ? readdirSync('supabase/migrations').filter((f) => f.endsWith('.sql')) : []`,
    renderAssertTruthy(runner, 'migrationFiles.length > 0', 'supabase/migrations SQL files must exist'),
    `const sql = migrationFiles.map((f) => readFileSync('supabase/migrations/' + f, 'utf8')).join('\\n')`,
    renderAssertTruthy(
      runner,
      '/ENABLE\\s+ROW\\s+LEVEL\\s+SECURITY/i.test(sql)',
      'migrations must include ENABLE ROW LEVEL SECURITY'
    ),
  ].filter(Boolean)

  return {
    path: `tests/gotchaslop-supabase-rls${ext}`,
    runner,
    description:
      'Draft test stub verifying Supabase migrations declare ENABLE ROW LEVEL SECURITY (manual role policy review still required).',
    content: renderRunnerSuite({
      runner,
      imports: [`import { existsSync, readdirSync, readFileSync } from 'node:fs'`],
      suiteName: 'GotchaSlop Supabase RLS Draft Regression',
      testName: 'enables ROW LEVEL SECURITY in supabase migrations',
      bodyLines,
    }),
  }
}

function buildFirebaseRulesTest(ctx: RuleTemplateContext): ProposedRegressionTest {
  const { runner } = ctx.env
  const cleanLocation = sanitizeRepoFileLocation(ctx.location)
  const rulesPath = cleanLocation && cleanLocation.endsWith('firestore.rules') ? cleanLocation : 'firestore.rules'
  const ext = resolveTestExtension(runner)
  const bodyLines = [
    runner === 'playwright' ? 'void page' : '',
    `const rulesPath = ${JSON.stringify(rulesPath)}`,
    renderAssertTruthy(runner, 'existsSync(rulesPath)', `${rulesPath} must exist`),
    `const rules = readFileSync(rulesPath, 'utf8')`,
    renderAssertFalsy(
      runner,
      '/allow\\s+[^;:\\r\\n]+:\\s*if\\s+(?:true|request\\.auth\\s*==\\s*null)/i.test(rules)',
      'firestore.rules must not contain wildcard unauthenticated allow rules'
    ),
  ].filter(Boolean)

  return {
    path: `tests/gotchaslop-firebase-rules${ext}`,
    runner,
    description:
      'Draft test stub verifying firestore.rules contains no wildcard unauthenticated allow rules (manual ownership review still required).',
    content: renderRunnerSuite({
      runner,
      imports: [`import { existsSync, readFileSync } from 'node:fs'`],
      suiteName: 'GotchaSlop Firestore Rules Draft Regression',
      testName: 'forbids wildcard unauthenticated allow rules in firestore.rules',
      bodyLines,
    }),
  }
}

function buildGenericRegressionStub(ctx: RuleTemplateContext): ProposedRegressionTest {
  const { runner } = ctx.env
  const ext = resolveTestExtension(runner)
  const safeRuleSlug = ctx.ruleId.replace(/[^a-z0-9-]/gi, '-').toLowerCase()
  const bodyLines = [
    runner === 'playwright' ? 'void page' : '',
    `const ruleId = ${JSON.stringify(ctx.ruleId)}`,
    renderAssertTruthy(runner, 'ruleId.length > 0', 'regression guard must track rule identifier'),
  ].filter(Boolean)

  return {
    path: `tests/gotchaslop-${safeRuleSlug}${ext}`,
    runner,
    description: `Draft regression stub tracking remediation verification for rule ${ctx.ruleId}.`,
    content: renderRunnerSuite({
      runner,
      imports: [],
      suiteName: `GotchaSlop Regression Stub (${ctx.ruleId})`,
      testName: `records manual verification check for ${ctx.ruleId}`,
      bodyLines,
    }),
  }
}

const RULE_TEST_BUILDERS: ReadonlyArray<readonly [RegExp, (ctx: RuleTemplateContext) => ProposedRegressionTest]> = [
  [/^(?:repo-tracked-env-secrets|repo-gitignore-missing-env)$/, buildEnvHygieneTest],
  [/^(?:repo-missing-safe-security-headers|repo-unsafe-x-frame-options-deny|runtime-sec-http-headers-cors)$/, buildSecurityHeadersTest],
  [/^repo-dynamic-google-fonts$/, buildFontSelfHostingTest],
  [/^repo-stripe-construct-event-raw-body$/, buildStripeRawBodyTest],
  [/^(?:repo-supabase-rls-missing|repo-supabase-rls-permissive-policy)$/, buildSupabaseRlsTest],
  [/^repo-firebase-open-rules$/, buildFirebaseRulesTest],
]

export function buildProposedTestsForRule(ctx: RuleTemplateContext): ProposedRegressionTest[] {
  const matched = RULE_TEST_BUILDERS.find(([pattern]) => pattern.test(ctx.ruleId))
  const builder = matched ? matched[1] : buildGenericRegressionStub
  return [builder(ctx)]
}
