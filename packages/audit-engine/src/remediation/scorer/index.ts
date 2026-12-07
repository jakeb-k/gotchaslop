import type { AuditFinding, ConfidenceLevel, RegressionRiskTier } from '../../contracts.js'
import type { RemediationContextInput, RemediationScoreResult } from '../types.js'
import { assertNoBannedWordingText } from '../wording.js'
import {
  normalizeBuilderPlatform,
  resolveCiWorkflowsFlag,
  resolveRuleScoringProfile,
} from './rule-profiles.js'

export const CONFIDENCE_LEVEL_RANK: Record<ConfidenceLevel, 1 | 2 | 3> = {
  low_contextual: 1,
  medium_heuristic: 2,
  high_deterministic_ast: 3,
}

export const REGRESSION_RISK_RANK: Record<RegressionRiskTier, 1 | 2 | 3> = {
  low_deterministic: 1,
  medium_assisted: 2,
  high_draft_manual: 3,
}

export function compareConfidenceLevels(a: ConfidenceLevel, b: ConfidenceLevel): number {
  return CONFIDENCE_LEVEL_RANK[a] - CONFIDENCE_LEVEL_RANK[b]
}

export function compareRegressionRiskTiers(a: RegressionRiskTier, b: RegressionRiskTier): number {
  return REGRESSION_RISK_RANK[a] - REGRESSION_RISK_RANK[b]
}

/**
 * Computes deterministic ordinal confidenceLevel, regressionRiskTier, key-rotation
 * requirement, Draft-only PR gating, and rationale for an audit finding.
 */
export function scoreFindingRemediation(
  finding: AuditFinding,
  context?: RemediationContextInput
): RemediationScoreResult {
  const platform = normalizeBuilderPlatform(context?.platform)
  const hasCiWorkflows = resolveCiWorkflowsFlag(context)
  const profile = resolveRuleScoringProfile(finding)

  const isActionable =
    finding.classification !== 'cannot_determine' && finding.classification !== 'not_assessed'

  const ciBlocksNonDraft = hasCiWorkflows === false
  const canAutoOpenNonDraftPr =
    isActionable && profile.regressionRiskTier !== 'high_draft_manual' && !ciBlocksNonDraft

  const platformNote =
    platform !== 'generic' ? ` Platform target: ${platform}.` : ''
  const ciNote =
    ciBlocksNonDraft && profile.regressionRiskTier !== 'high_draft_manual'
      ? ' No .github/workflows CI detected; downstream Fix PRs must open as Draft only.'
      : ''

  const rationale = `${profile.rationale}${platformNote}${ciNote}`.trim()
  assertNoBannedWordingText(rationale, `scorer:${finding.rule.id}`)

  return {
    findingId: finding.id,
    ruleId: finding.rule.id,
    classification: finding.classification,
    confidenceLevel: profile.confidenceLevel,
    confidenceRank: CONFIDENCE_LEVEL_RANK[profile.confidenceLevel],
    regressionRiskTier: profile.regressionRiskTier,
    regressionRiskRank: REGRESSION_RISK_RANK[profile.regressionRiskTier],
    requiresKeyRotation: profile.requiresKeyRotation,
    canAutoOpenNonDraftPr,
    isActionable,
    platform,
    rationale,
  }
}

export function scoreFindingsRemediation(
  findings: readonly AuditFinding[],
  context?: RemediationContextInput
): RemediationScoreResult[] {
  return findings.map((finding) => scoreFindingRemediation(finding, context))
}

export { normalizeBuilderPlatform } from './rule-profiles.js'
