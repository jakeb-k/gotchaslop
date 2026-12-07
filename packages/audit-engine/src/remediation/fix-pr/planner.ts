import { Redactor } from '../../redactor/index.js'
import type { AppFrameworkStack, RepoFileEntry } from '../../repo-analyzer/types.js'
import { buildBuilderPrompt } from '../prompts/builder-prompt.js'
import { assertValidRedactionContext } from '../redaction-helper.js'
import { generateProposedRegressionTests } from '../regression-tests/index.js'
import type { ProposedRegressionTest } from '../regression-tests/types.js'
import { scoreFindingRemediation } from '../scorer/index.js'
import type { BuilderPlatformTarget } from '../types.js'
import { assertNoBannedWordingText } from '../wording.js'
import {
  buildFirebaseRulesDraftPatches,
  buildStripeRawBodyPatches,
  buildSupabaseRlsDraftPatches,
} from './patch-builders-advanced.js'
import {
  buildEnvCleanupPatches,
  buildFontSelfHostPatches,
  buildSafeSecurityHeaderPatches,
} from './patch-builders-core.js'
import { assertSafeGitRef, assertSafeRepoRelativePath } from './path-safety.js'
import {
  assemblePrCopy,
  redactTextOnly,
  resolveDraftPolicy,
  stripTargetDerivedTokens,
} from './pr-copy.js'
import type { BuildFixPrPlanInput, FixPrFilePatch, FixPrPlan } from './types.js'

function buildPatchesForRule(params: {
  ruleId: string
  location: string
  framework: AppFrameworkStack
  platform: BuilderPlatformTarget
  files?: readonly RepoFileEntry[]
}): FixPrFilePatch[] {
  const { ruleId, location, framework, platform, files } = params
  if (ruleId === 'repo-tracked-env-secrets' || ruleId === 'repo-gitignore-missing-env') {
    return buildEnvCleanupPatches(ruleId, location, files)
  }
  if (ruleId === 'repo-dynamic-google-fonts') {
    return buildFontSelfHostPatches({ location, framework, platform, files })
  }
  if (
    ruleId === 'repo-missing-safe-security-headers' ||
    ruleId === 'repo-unsafe-x-frame-options-deny' ||
    ruleId === 'runtime-sec-http-headers-cors'
  ) {
    return buildSafeSecurityHeaderPatches({ location, framework, files })
  }
  if (ruleId === 'repo-stripe-construct-event-raw-body') {
    return buildStripeRawBodyPatches({ location, framework, platform, files })
  }
  if (ruleId === 'repo-supabase-rls-missing' || ruleId === 'repo-supabase-rls-permissive-policy') {
    return buildSupabaseRlsDraftPatches(ruleId, location)
  }
  if (ruleId === 'repo-firebase-open-rules') {
    return buildFirebaseRulesDraftPatches(location)
  }
  return []
}

function buildBranchName(ruleId: string, findingId: string): string {
  const ruleSlug = ruleId
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 36)
  const idSlug = findingId
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '')
    .slice(0, 8)
  return `gotchaslop/fix-${ruleSlug}-${idSlug || 'patch'}`
}

function normalizeFindingLocation(ruleId: string, rawLocation?: string): string {
  const trimmed = rawLocation?.trim() ?? ''
  if (!trimmed) return ''
  const isSupabaseRls =
    ruleId === 'repo-supabase-rls-missing' || ruleId === 'repo-supabase-rls-permissive-policy'
  if (isSupabaseRls) {
    return trimmed.replace(/#L\d+(?:-L?\d+)?$/i, '').trim()
  }
  return trimmed.split('#')[0]?.trim() ?? ''
}

function finalizePatch(params: {
  patch: FixPrFilePatch
  redactor: Redactor
  input: BuildFixPrPlanInput
}): FixPrFilePatch {
  const { patch, redactor, input } = params
  const safePath = assertSafeRepoRelativePath(patch.path, 'fix_pr_patch')
  const description = redactTextOnly({
    text: patch.description,
    redactor,
    input,
    label: `fix_pr_patch_desc:${safePath}`,
  })
  const authoredDescription = stripTargetDerivedTokens(
    description,
    [safePath, input.finding.location ?? ''].filter(Boolean)
  )
  assertNoBannedWordingText(authoredDescription, `fix_pr_patch_desc:${safePath}`)

  const content =
    patch.content !== null
      ? redactTextOnly({
          text: patch.content,
          redactor,
          input,
          label: `fix_pr_patch_content:${safePath}`,
        })
      : null

  return { ...patch, path: safePath, description, content }
}

function collectFinalizedPatches(params: {
  rawRulePatches: readonly FixPrFilePatch[]
  proposedRegressionTests: readonly ProposedRegressionTest[]
  redactor: Redactor
  input: BuildFixPrPlanInput
}): { patches: FixPrFilePatch[]; hasAutomatedRulePatches: boolean } {
  const seenPaths = new Set<string>()
  const patches: FixPrFilePatch[] = []

  const appendUnique = (rawPatch: FixPrFilePatch) => {
    const finalized = finalizePatch({
      patch: rawPatch,
      redactor: params.redactor,
      input: params.input,
    })
    if (!seenPaths.has(finalized.path)) {
      seenPaths.add(finalized.path)
      patches.push(finalized)
    }
  }

  for (const rawPatch of params.rawRulePatches) {
    appendUnique(rawPatch)
  }

  const hasAutomatedRulePatches = patches.length > 0
  if (hasAutomatedRulePatches) {
    for (const testSpec of params.proposedRegressionTests) {
      appendUnique({
        path: testSpec.path,
        mode: 'upsert',
        content: testSpec.content,
        sha: undefined,
        description: testSpec.description,
      })
    }
  }

  return { patches, hasAutomatedRulePatches }
}

function resolveCleanFindingLocation(input: BuildFixPrPlanInput, redactor: Redactor): string {
  const normalized = normalizeFindingLocation(input.finding.rule.id, input.finding.location)
  return normalized
    ? redactTextOnly({ text: normalized, redactor, input, label: 'fix_pr_location' })
    : ''
}

function buildScoreAndPrompt(
  input: BuildFixPrPlanInput,
  env: { ciWorkflowDetected: boolean; framework: ReturnType<typeof generateProposedRegressionTests>['environment']['framework']; platform: ReturnType<typeof generateProposedRegressionTests>['environment']['platform'] },
  redactor: Redactor
) {
  const score =
    input.score ??
    scoreFindingRemediation(input.finding, {
      platform: env.platform,
      framework: env.framework,
      hasCiWorkflows: env.ciWorkflowDetected,
    })
  const builderPrompt = buildBuilderPrompt({
    finding: input.finding,
    platform: env.platform,
    framework: env.framework,
    hasCiWorkflows: env.ciWorkflowDetected,
    score,
    redactionContext: input.redactionContext,
    redactor,
    extraSecretLiterals: input.extraSecretLiterals,
  })
  return { score, builderPrompt }
}

/**
 * Builds a deterministic Fix PR plan with file patches, adaptive regression tests,
 * Draft PR gating (high risk or missing CI workflows), secret redaction verification,
 * and banned legal-finality wording enforcement (Contracts C08 & C09).
 */
export function buildFixPrPlan(input: BuildFixPrPlanInput): FixPrPlan {
  assertValidRedactionContext(input.redactionContext, 'Fix PR planner')
  const redactor = input.redactor ?? new Redactor()

  const baseBranch = assertSafeGitRef(input.baseBranch?.trim() || 'main', 'fix_pr_base_branch')
  const branchName = assertSafeGitRef(
    buildBranchName(input.finding.rule.id, input.finding.id),
    'fix_pr_branch_name'
  )

  const regressionResult = generateProposedRegressionTests({
    finding: input.finding,
    files: input.files,
    platform: input.platform,
    framework: input.framework,
    hasCiWorkflows: input.hasCiWorkflows,
    redactionContext: input.redactionContext,
    redactor,
    extraSecretLiterals: input.extraSecretLiterals,
  })
  const { ciWorkflowDetected, framework, platform } = regressionResult.environment
  const { score, builderPrompt } = buildScoreAndPrompt(input, regressionResult.environment, redactor)

  const cleanLocation = resolveCleanFindingLocation(input, redactor)
  const rawRulePatches = buildPatchesForRule({
    ruleId: input.finding.rule.id,
    location: cleanLocation,
    framework,
    platform,
    files: input.files,
  })
  const { patches, hasAutomatedRulePatches } = collectFinalizedPatches({
    rawRulePatches,
    proposedRegressionTests: regressionResult.proposedRegressionTests,
    redactor,
    input,
  })

  const targetDerivedTokens = [
    cleanLocation,
    input.finding.location ?? '',
    ...patches.map((p) => p.path),
    ...regressionResult.proposedRegressionTests.map((t) => t.path),
  ].filter(Boolean)

  const { isDraft, draftReasons } = resolveDraftPolicy(score, ciWorkflowDetected)
  const copy = assemblePrCopy({
    input,
    redactor,
    score,
    isDraft,
    draftReasons,
    patches,
    proposedRegressionTests: regressionResult.proposedRegressionTests,
    problemSummary: builderPrompt.problemSummary,
    targetDerivedTokens,
  })

  return {
    findingId: input.finding.id,
    ruleId: input.finding.rule.id,
    platform,
    framework,
    ciWorkflowDetected,
    isDraft,
    draftReasons,
    requiresKeyRotation: score.requiresKeyRotation,
    deployEnvParityWarning: copy.deployEnvParityWarning,
    keyRotationNotice: copy.keyRotationNotice,
    baseBranch,
    branchName,
    commitMessage: copy.commitMessage,
    prTitle: copy.prTitle,
    prBody: copy.prBody,
    patches,
    proposedRegressionTests: regressionResult.proposedRegressionTests,
    builderPrompt,
    score,
    canOpenPr: score.isActionable && hasAutomatedRulePatches,
  }
}
