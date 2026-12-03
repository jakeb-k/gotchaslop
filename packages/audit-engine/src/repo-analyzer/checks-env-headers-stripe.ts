import type { JurisdictionProfile, RuleMetadata } from '../contracts.js'
import type { PlatformDetectionResult, RawRepoFinding, RepoFileEntry } from './types.js'

const TRACKED_ENV_PATH_RE = /^(?:.*\/)?\.env(?:\.(?!example$|sample$|template$)[^/]+)?$/i
const PLACEHOLDER_VALUE_RE = /^(?:changeme|placeholder|example|your[_-].+|xxx+)$/i
const HEADER_CONFIG_FILE_RE =
  /(?:next\.config\.|vite\.config\.|vercel\.json|netlify\.toml|src\/server\/|server\/|app\/.+\.ts$|index\.html$)/i
const X_FRAME_OPTIONS_DENY_RE =
  /x-frame-options['"\s:=,]+(?:value['"\s:=]+|content['"\s:=]+)?deny\b/i

function buildRule(
  id: string,
  citation: string,
  jurisdiction: JurisdictionProfile,
  boundary: string
): RuleMetadata {
  return {
    id,
    version: '1.0.0',
    sourceCitation: citation,
    sourceEffectiveDate: '2025-10-03',
    jurisdiction,
    exclusions: [
      'Static repository analysis only; does not inspect host environment secrets or runtime proxy headers.',
    ],
    evidenceBoundary: boundary,
  }
}

function parseEnvSecretAssignments(content: string): { lines: string[]; literals: string[] } {
  const lines: string[] = []
  const literals: string[] = []
  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = rawLine.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    const eqIndex = trimmed.indexOf('=')
    if (eqIndex <= 0) continue
    const key = trimmed.slice(0, eqIndex).trim()
    const rawVal = trimmed.slice(eqIndex + 1).trim().replace(/^['"]|['"]$/g, '')
    if (!rawVal || rawVal.length < 4 || PLACEHOLDER_VALUE_RE.test(rawVal)) continue
    lines.push(`${key}=${rawVal}`)
    literals.push(rawVal)
  }
  return { lines, literals }
}

function gitignoreCoversEnv(content: string): boolean {
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#')) continue
    if (/^(?:\/)?\.env(?:\.\*|\*|\.local|\.\w+)?$/.test(line) || line === '*.env') {
      return true
    }
  }
  return false
}

export function checkTrackedEnvAndGitignore(
  files: readonly RepoFileEntry[],
  jurisdiction: JurisdictionProfile
): RawRepoFinding[] {
  const findings: RawRepoFinding[] = []
  const trackedEnvFiles = files.filter((f) => TRACKED_ENV_PATH_RE.test(f.path))
  const envRule = buildRule(
    'repo-tracked-env-secrets',
    'OWASP Secrets Management Cheat Sheet; Git Hygiene C07/C08',
    jurisdiction,
    'Inspects tracked .env* files in the repository tree and scrubs credential literals with HMAC-SHA256.'
  )

  for (const envFile of trackedEnvFiles) {
    const { lines, literals } = parseEnvSecretAssignments(envFile.content)
    if (lines.length === 0) continue
    findings.push({
      rule: envRule,
      classification: 'observed_fact',
      severity: 'critical',
      title: `Tracked ${envFile.path} file contains environment secrets`,
      summary:
        `A tracked ${envFile.path} file with ${lines.length} secret assignment(s) is committed in the repository tree; removing the file alone does not rotate exposed keys.`,
      rawSnippet: lines.slice(0, 5).join(' ; '),
      location: envFile.path,
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'low_deterministic',
      extraSecretLiterals: literals,
    })
  }

  const gitignore = files.find((f) => f.path === '.gitignore')
  const coversEnv = gitignore ? gitignoreCoversEnv(gitignore.content) : false
  if (!coversEnv) {
    findings.push({
      rule: buildRule(
        'repo-gitignore-missing-env',
        'GotchaSlop C07/C08 Repository Secret Hygiene Baseline',
        jurisdiction,
        'Checks root .gitignore for an explicit .env exclusion pattern.'
      ),
      classification: 'observed_fact',
      severity: trackedEnvFiles.length > 0 ? 'high' : 'medium',
      title: '.gitignore is missing an exclusion rule for .env files',
      summary: gitignore
        ? 'Root .gitignore does not ignore .env or .env.* files, risking accidental credential commits.'
        : 'Repository does not include a root .gitignore file excluding .env files.',
      rawSnippet: gitignore ? '.gitignore present without .env pattern' : '.gitignore file absent',
      location: '.gitignore',
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'low_deterministic',
    })
  }

  return findings
}

function checkDynamicGoogleFonts(
  files: readonly RepoFileEntry[],
  jurisdiction: JurisdictionProfile
): RawRepoFinding[] {
  const fontFiles = files.filter((f) => /\.(?:html|css|scss|ts|tsx|js|jsx|mjs|cjs)$/i.test(f.path))
  const fontRule = buildRule(
    'repo-dynamic-google-fonts',
    'OAIC APP 1 / CalOPPA Third-Party Subresource Disclosure Guidance',
    jurisdiction,
    'Scans static templates, styles, and build configs for external fonts.googleapis.com references.'
  )
  const findings: RawRepoFinding[] = []
  for (const file of fontFiles) {
    if (!/fonts\.googleapis\.com/i.test(file.content)) continue
    const match = /https?:\/\/fonts\.googleapis\.com[^\s'"`)>]+/i.exec(file.content)
    findings.push({
      rule: fontRule,
      classification: 'observed_fact',
      severity: 'medium',
      title: 'Dynamic Google Fonts stylesheet loads external font subresources',
      summary:
        `${file.path} references fonts.googleapis.com, transmitting visitor IP and header metadata to Google unless self-hosted or disclosed.`,
      rawSnippet: match ? match[0] : 'fonts.googleapis.com',
      location: file.path,
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'low_deterministic',
    })
  }
  return findings
}

function checkPreviewFrameOptions(
  headerConfigFiles: readonly RepoFileEntry[],
  platform: PlatformDetectionResult,
  jurisdiction: JurisdictionProfile
): RawRepoFinding[] {
  const isPreviewBuilder =
    platform.buildersDetected.includes('lovable') || platform.buildersDetected.includes('bolt')
  if (!isPreviewBuilder) return []

  const denyFile = headerConfigFiles.find((f) => X_FRAME_OPTIONS_DENY_RE.test(f.content))
  if (!denyFile) return []

  return [
    {
      rule: buildRule(
        'repo-unsafe-x-frame-options-deny',
        'GotchaSlop C08 Iframe-Safe Builder Preview Header Baseline',
        jurisdiction,
        'Detects X-Frame-Options: DENY in repositories built with Lovable or Bolt preview embeds.'
      ),
      classification: 'observed_fact',
      severity: 'medium',
      title: 'X-Frame-Options: DENY conflicts with Lovable/Bolt preview iframe embedding',
      summary:
        `${denyFile.path} sets X-Frame-Options: DENY on a ${platform.builder} project, breaking builder preview iframes instead of using iframe-safe baseline headers or scoped frame-ancestors.`,
      rawSnippet: 'X-Frame-Options: DENY',
      location: denyFile.path,
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'low_deterministic',
    },
  ]
}

function checkBaselineSecurityHeaders(
  headerConfigFiles: readonly RepoFileEntry[],
  platform: PlatformDetectionResult,
  jurisdiction: JurisdictionProfile
): RawRepoFinding[] {
  const webFrameworks = new Set(['nextjs', 'vite_react', 'express'])
  const isWebApp = headerConfigFiles.length > 0 || webFrameworks.has(platform.framework)
  if (!isWebApp) return []

  const combined = headerConfigFiles.map((f) => f.content).join('\n')
  const hasNosniff = /x-content-type-options/i.test(combined) && /nosniff/i.test(combined)
  const hasReferrerPolicy = /referrer-policy/i.test(combined)
  if (hasNosniff && hasReferrerPolicy) return []

  return [
    {
      rule: buildRule(
        'repo-missing-safe-security-headers',
        'OWASP HTTP Security Response Headers Cheat Sheet; GotchaSlop C08',
        jurisdiction,
        'Checks static header configs and server entrypoints for X-Content-Type-Options: nosniff and Referrer-Policy.'
      ),
      classification: 'observed_fact',
      severity: 'medium',
      title: 'Missing baseline iframe-safe security headers (X-Content-Type-Options / Referrer-Policy)',
      summary:
        'Repository configuration does not declare X-Content-Type-Options: nosniff and Referrer-Policy: strict-origin-when-cross-origin.',
      rawSnippet: `nosniff=${String(hasNosniff)}, referrer-policy=${String(hasReferrerPolicy)}`,
      location: headerConfigFiles[0]?.path ?? 'headers.config',
      confidenceLevel: 'medium_heuristic',
      regressionRiskTier: 'low_deterministic',
    },
  ]
}

export function checkFontsAndSecurityHeaders(
  files: readonly RepoFileEntry[],
  platform: PlatformDetectionResult,
  jurisdiction: JurisdictionProfile
): RawRepoFinding[] {
  const headerConfigFiles = files.filter((f) => HEADER_CONFIG_FILE_RE.test(f.path))
  return [
    ...checkDynamicGoogleFonts(files, jurisdiction),
    ...checkPreviewFrameOptions(headerConfigFiles, platform, jurisdiction),
    ...checkBaselineSecurityHeaders(headerConfigFiles, platform, jurisdiction),
  ]
}

function hasStripeRawBodyBug(content: string): string | null {
  if (/constructEvent\s*\(\s*JSON\.parse\s*\(/.test(content)) {
    return 'constructEvent(JSON.parse(...))'
  }
  const parsedVarMatch =
    /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:JSON\.parse\s*\(|await\s+\w+\.json\s*\()/.exec(
      content
    )
  if (parsedVarMatch?.[1]) {
    const constructRe = new RegExp(`constructEvent\\s*\\(\\s*${parsedVarMatch[1]}\\b`)
    if (constructRe.test(content)) {
      return `${parsedVarMatch[0]} -> constructEvent(${parsedVarMatch[1]}, ...)`
    }
  }
  const usesExpressJson =
    /\bconstructEvent\s*\(\s*req\.body\b/.test(content) &&
    /express\.json\s*\(|bodyParser\.json\s*\(/.test(content) &&
    !/express\.raw\s*\(|verify\s*:/.test(content)
  return usesExpressJson ? 'express.json() paired with constructEvent(req.body, ...)' : null
}

export function checkStripeConstructEventRawBody(
  files: readonly RepoFileEntry[],
  jurisdiction: JurisdictionProfile
): RawRepoFinding[] {
  const codeFiles = files.filter((f) => /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(f.path))
  const rule = buildRule(
    'repo-stripe-construct-event-raw-body',
    'Stripe Webhook Signature Verification Guide (constructEvent Raw Body Requirement)',
    jurisdiction,
    'Inspects static TypeScript/JavaScript source for stripe.webhooks.constructEvent paired with JSON-parsed request bodies.'
  )

  const findings: RawRepoFinding[] = []
  for (const file of codeFiles) {
    if (!/constructEvent\s*\(/.test(file.content)) continue
    const bugEvidence = hasStripeRawBodyBug(file.content)
    if (!bugEvidence) continue
    findings.push({
      rule,
      classification: 'observed_fact',
      severity: 'high',
      title: 'Stripe webhooks.constructEvent receives JSON-parsed body instead of raw bytes',
      summary:
        `${file.path} parses the webhook payload as JSON before calling constructEvent, breaking Stripe HMAC signature verification.`,
      rawSnippet: bugEvidence,
      location: file.path,
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'low_deterministic',
    })
  }
  return findings
}
