import type { ConfidenceLevel, FindingClassification, RegressionRiskTier } from '../contracts.js'
import type { AppFrameworkStack, PlatformDetectionResult } from '../repo-analyzer/types.js'

export type BuilderPlatformTarget =
  | 'lovable'
  | 'bolt'
  | 'v0'
  | 'replit'
  | 'cursor'
  | 'generic'

export interface RemediationContextInput {
  platform?: BuilderPlatformTarget | PlatformDetectionResult | string | null
  framework?: AppFrameworkStack | string | null
  hasCiWorkflows?: boolean
}

export interface RemediationScoreResult {
  findingId: string
  ruleId: string
  classification: FindingClassification
  confidenceLevel: ConfidenceLevel
  confidenceRank: 1 | 2 | 3
  regressionRiskTier: RegressionRiskTier
  regressionRiskRank: 1 | 2 | 3
  requiresKeyRotation: boolean
  canAutoOpenNonDraftPr: boolean
  isActionable: boolean
  platform: BuilderPlatformTarget
  rationale: string
}
