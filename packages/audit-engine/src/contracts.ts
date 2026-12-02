/**
 * Foundational contracts shared across the stateless audit engine and queue boundary.
 * Keep this module free of framework, database, and Playwright dependencies.
 */

export type JurisdictionProfile = 'AU' | 'US-Federal' | 'US-CA'

export type FindingClassification =
  | 'observed_fact'
  | 'conditional_signal'
  | 'cannot_determine'
  | 'not_assessed'

export type ScanStopState =
  | 'completed'
  | 'incomplete_blocked_by_control'
  | 'cancelled'
  | 'failed_recoverable'
  | 'failed_terminal'

export type ConfidenceLevel = 'high_deterministic_ast' | 'medium_heuristic' | 'low_contextual'

export type RegressionRiskTier = 'low_deterministic' | 'medium_assisted' | 'high_draft_manual'

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export interface RuleMetadata {
  id: string
  version: string
  sourceCitation: string
  sourceEffectiveDate: string
  jurisdiction: JurisdictionProfile
  exclusions: string[]
  evidenceBoundary: string
}

export interface AuditJobPayload {
  scanExecutionId: string
  workspaceId: string
  targetId: string
  targetUrl: string
  jurisdiction: JurisdictionProfile
  predecessorExecutionId?: string | null
  repositoryRef?: {
    owner: string
    repo: string
    defaultBranch: string
  } | null
  requestedAt: string
}

export interface AuditFinding {
  id: string
  rule: RuleMetadata
  classification: FindingClassification
  severity: FindingSeverity
  title: string
  summary: string
  evidenceSnippet: string
  location?: string
  confidenceLevel: ConfidenceLevel
  regressionRiskTier: RegressionRiskTier
  secretFingerprints?: string[]
}

export interface RedactedSecretMatch {
  kind: string
  maskedPreview: string
  fingerprintHmac: string
}

export interface RedactedPayload<T = unknown> {
  data: T
  redactedCount: number
  matches: RedactedSecretMatch[]
}
