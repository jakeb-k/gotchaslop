import type { Redactor } from '../../redactor/index.js'
import { redactAndVerifyText } from '../redaction-helper.js'
import type { ProposedRegressionTest } from '../regression-tests/types.js'
import type { RemediationScoreResult } from '../types.js'
import { assertNoBannedWordingText } from '../wording.js'
import type { BuildFixPrPlanInput, FixPrFilePatch } from './types.js'

const CI_UNVERIFIED_WARNING =
  'Unverified by CI — no .github/workflows detected; review before merging'
const HIGH_RISK_MANUAL_WARNING =
  'Manual review required: high regression-risk change — opened as Draft PR only.'
const DEPLOY_ENV_PARITY_WARNING =
  'Deploy-env parity check: before deploying, confirm all variables removed from tracked .env files are configured in your hosting provider environment secrets (Vercel, Lovable Cloud, Replit Secrets, Netlify, or Docker).'
const KEY_ROTATION_PR_NOTICE =
  'MANDATORY KEY ROTATION GATE: Deleting .env from git does NOT revoke exposed credentials. Rotate and revoke leaked keys in provider dashboards before considering this finding resolved.'

export function resolveDraftPolicy(
  score: RemediationScoreResult,
  ciWorkflowDetected: boolean
): {
  isDraft: boolean
  draftReasons: string[]
} {
  const draftReasons: string[] = []
  if (score.regressionRiskTier === 'high_draft_manual') {
    draftReasons.push(HIGH_RISK_MANUAL_WARNING)
  }
  if (!ciWorkflowDetected) {
    draftReasons.push(CI_UNVERIFIED_WARNING)
  }
  return {
    isDraft: draftReasons.length > 0,
    draftReasons,
  }
}

export function redactTextOnly(params: {
  text: string
  redactor: Redactor
  input: BuildFixPrPlanInput
  label: string
}): string {
  return redactAndVerifyText({
    input: params.text,
    redactor: params.redactor,
    context: params.input.redactionContext,
    extraLiterals: params.input.extraSecretLiterals ?? [],
    callerLabel: params.label,
  }).text
}

export function stripTargetDerivedTokens(text: string, tokens: readonly string[]): string {
  let out = text
  for (const token of tokens) {
    if (token.length > 0) {
      out = out.split(token).join('')
    }
  }
  return out
}

function formatPrBody(params: {
  ruleId: string
  problemSummary: string
  score: RemediationScoreResult
  draftReasons: readonly string[]
  patches: readonly FixPrFilePatch[]
  proposedRegressionTests: readonly ProposedRegressionTest[]
  deployEnvParityWarning: string | null
  keyRotationNotice: string | null
}): string {
  const confidenceBadge = `Confidence: \`${params.score.confidenceLevel}\` (${params.score.confidenceRank}/3)`
  const riskBadge = `Regression Risk: \`${params.score.regressionRiskTier}\` (${params.score.regressionRiskRank}/3)`
  const draftBlock =
    params.draftReasons.length > 0
      ? ['### Draft PR Policy Notices', ...params.draftReasons.map((r) => `- ${r}`), '']
      : []
  const envBlock = params.deployEnvParityWarning
    ? ['### Deploy Environment Parity Warning', params.deployEnvParityWarning, '']
    : []
  const rotationBlock = params.keyRotationNotice
    ? ['### Mandatory Key Rotation Notice', params.keyRotationNotice, '']
    : []
  const patchLines =
    params.patches.length > 0
      ? params.patches.map((p) => `- \`${p.path}\` (${p.mode}): ${p.description}`)
      : ['- No automated code patches emitted; apply manual guidance below.']
  const testLines = params.proposedRegressionTests.map(
    (t) => `- \`${t.path}\` (\`${t.runner}\`): ${t.description}`
  )

  return [
    `## GotchaSlop Fix PR — \`${params.ruleId}\``,
    '',
    `${confidenceBadge} | ${riskBadge}`,
    '',
    params.problemSummary,
    '',
    ...draftBlock,
    ...envBlock,
    ...rotationBlock,
    '### File Patches',
    ...patchLines,
    '',
    '### Proposed Regression Tests',
    ...testLines,
    '',
  ].join('\n')
}

export function assemblePrCopy(params: {
  input: BuildFixPrPlanInput
  redactor: Redactor
  score: RemediationScoreResult
  isDraft: boolean
  draftReasons: readonly string[]
  patches: readonly FixPrFilePatch[]
  proposedRegressionTests: readonly ProposedRegressionTest[]
  problemSummary: string
  targetDerivedTokens: readonly string[]
}) {
  const isEnvRule =
    params.input.finding.rule.id === 'repo-tracked-env-secrets' ||
    params.input.finding.rule.id === 'repo-gitignore-missing-env'
  const deployEnvParityWarning = isEnvRule ? DEPLOY_ENV_PARITY_WARNING : null
  const keyRotationNotice = params.score.requiresKeyRotation ? KEY_ROTATION_PR_NOTICE : null
  const prefix = params.isDraft ? '[Draft] ' : ''

  const prTitle = redactTextOnly({
    text: `${prefix}fix(${params.input.finding.rule.id}): ${params.input.finding.title}`.slice(0, 120),
    redactor: params.redactor,
    input: params.input,
    label: 'fix_pr_title',
  })
  const commitMessage = redactTextOnly({
    text: `fix(${params.input.finding.rule.id}): apply GotchaSlop deterministic remediation`,
    redactor: params.redactor,
    input: params.input,
    label: 'fix_pr_commit',
  })
  const prBody = redactTextOnly({
    text: formatPrBody({
      ruleId: params.input.finding.rule.id,
      problemSummary: params.problemSummary,
      score: params.score,
      draftReasons: params.draftReasons,
      patches: params.patches,
      proposedRegressionTests: params.proposedRegressionTests,
      deployEnvParityWarning,
      keyRotationNotice,
    }),
    redactor: params.redactor,
    input: params.input,
    label: 'fix_pr_body',
  })

  const authoredProse = [
    commitMessage,
    params.problemSummary,
    ...params.draftReasons,
    deployEnvParityWarning ?? '',
    keyRotationNotice ?? '',
    stripTargetDerivedTokens(prBody, params.targetDerivedTokens),
  ].join('\n')
  assertNoBannedWordingText(authoredProse, `fix_pr_authored:${params.input.finding.rule.id}`)

  return { deployEnvParityWarning, keyRotationNotice, prTitle, commitMessage, prBody }
}
