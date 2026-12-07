import type { AuditFinding, JurisdictionProfile } from '../../contracts.js'
import type { Redactor, RedactionContext } from '../../redactor/index.js'
import type { AppFrameworkStack, PlatformDetectionResult } from '../../repo-analyzer/types.js'
import type { BuilderPlatformTarget, RemediationScoreResult } from '../types.js'

export type FindingWithOptionalEvidence = AuditFinding & {
  redactedEvidence?: Record<string, unknown>
}

export interface BuildBuilderPromptInput {
  finding: FindingWithOptionalEvidence
  platform?: BuilderPlatformTarget | PlatformDetectionResult | string | null
  framework?: AppFrameworkStack | string | null
  hasCiWorkflows?: boolean
  score?: RemediationScoreResult
  redactionContext: RedactionContext
  redactor?: Redactor
  extraSecretLiterals?: readonly string[]
}

export interface BuilderPromptResult {
  findingId: string
  ruleId: string
  platform: BuilderPlatformTarget
  platformLabel: string
  problemSummary: string
  steps: string[]
  guardrails: string[]
  keyRotationNotice: string | null
  promptText: string
  score: RemediationScoreResult
}

export interface BuildDisclosureChecklistInput {
  finding: FindingWithOptionalEvidence
  redactionContext: RedactionContext
  redactor?: Redactor
  extraSecretLiterals?: readonly string[]
}

export interface FactualDisclosureChecklist {
  findingId: string
  ruleId: string
  jurisdiction: JurisdictionProfile
  isPolicyGenerated: false
  disclaimer: string
  observedDataCollected: string[]
  observedThirdPartyResources: string[]
  observedClaimsAndBilling: string[]
  jurisdictionThresholds: string[]
  verificationQuestions: string[]
  checklistMarkdown: string
}
