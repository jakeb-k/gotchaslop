import type {
  FindingClassification,
  FindingSeverity,
  JurisdictionProfile,
} from '@gotchaslop/audit-engine'
import type { DispositionStatus } from '../dispositions/types.js'

export type DossierBucketKey =
  | 'observed_facts'
  | 'conditional_signals'
  | 'cannot_determine'
  | 'not_assessed'
  | 'blocked_by_target_control'

export type JurisdictionPreloadView = {
  defaultJurisdiction: JurisdictionProfile
  matchedCountry: string | null
  matchedRegion: string | null
  defaultedToFallback: boolean
  scopeBoundaryNote: string
  availableProfiles: JurisdictionProfile[]
}

export type ClassificationCounts = {
  observed_fact: number
  conditional_signal: number
  cannot_determine: number
  not_assessed: number
}

export type SeverityCounts = {
  critical: number
  high: number
  medium: number
  low: number
  info: number
}

export type FixPrSummaryDto = {
  totalPlans: number
  draftCount: number
  readyCount: number
  prOpenedCount: number
  mergedCount: number
  latestPrUrl: string | null
}

export type ScanSummaryBriefDto = {
  id: string
  status: string
  jurisdiction: string
  completedAt: string | null
  createdAt: string
}

export type HubTargetSummaryDto = {
  id: string
  label: string
  url: string
  kind: 'synthetic_showcase' | 'external_url'
  verificationStatus: 'pre_authorized' | 'unverified' | 'verified' | 'revoked'
  connectedRepo: string | null
  openIssueCount: number
  openCountsByClassification: ClassificationCounts
  openCountsBySeverity: SeverityCounts
  fixPrSummary: FixPrSummaryDto
  pendingKeyRotationsCount: number
  lastScan: ScanSummaryBriefDto | null
}

export type HubPageProps = {
  workspace: {
    id: string
    name: string
    slug: string
  }
  targets: HubTargetSummaryDto[]
  totals: {
    connectedTargets: number
    openIssues: number
    pendingKeyRotations: number
    openFixPrs: number
  }
  jurisdictionLauncher: JurisdictionPreloadView
}

export type DispositionSummaryDto = {
  id: string
  disposition: DispositionStatus
  rationale: string
  actorUserId: number | null
  createdAt: string
}

export type ProposedRegressionTestDto = {
  path: string
  runner: string
  description: string
  content: string
}

export type RemediationSummaryDto = {
  id: string
  status: string
  confidenceLevel: string
  regressionRiskTier: string
  prUrl: string | null
  prNumber: number | null
  branchName: string | null
  builderPrompt: string
  proposedTests: ProposedRegressionTestDto[]
}

export type RerunDiffItemDto = {
  findingKey: string
  id: string
  ruleId: string
  classification: string
  severity: string
  title: string
  location: string | null
  secretFingerprintHmac: string | null
  secretFingerprints: string[]
  rotationAttested: boolean
}

export type RerunDiffDto = {
  predecessorExecutionId: string
  currentExecutionId: string
  resolved: RerunDiffItemDto[]
  persisting: RerunDiffItemDto[]
  regressed: RerunDiffItemDto[]
  rotationRequired: RerunDiffItemDto[]
  resolvedCount: number
  persistingCount: number
  regressedCount: number
  rotationRequiredCount: number
  isDeterministicMatch: boolean
}

export type QueueIssueItemDto = {
  id: string
  scanExecutionId: string
  ruleId: string
  ruleVersion: string
  classification: FindingClassification
  severity: FindingSeverity
  title: string
  summary: string
  evidenceSnippet: string
  location: string | null
  secretFingerprintHmac: string | null
  rotationAttested: boolean
  latestDisposition: DispositionSummaryDto | null
  remediationPlan: RemediationSummaryDto | null
  createdAt: string
}

export type QueuePageProps = {
  target: {
    id: string
    label: string
    url: string
    kind: 'synthetic_showcase' | 'external_url'
    verificationStatus: string
    demoSlug: string | null
    connectedRepo: string | null
  }
  latestScan: ScanSummaryBriefDto | null
  selectedScanId: string | null
  recentScans: ScanSummaryBriefDto[]
  issues: QueueIssueItemDto[]
  pendingKeyRotationsCount: number
  fixPrSummary: FixPrSummaryDto
  filters: {
    classification: string
    severity: string
    dispositionStatus: string
  }
}

export type DossierFindingItemDto = {
  id: string
  ruleId: string
  ruleVersion: string
  classification: FindingClassification
  severity: FindingSeverity
  title: string
  summary: string
  evidenceSnippet: string
  location: string | null
  confidenceLevel: string
  regressionRiskTier: string
  sourceCitation: string
  sourceEffectiveDate: string
  jurisdiction: string
  evidenceBoundary: string
  exclusions: string[]
  secretFingerprintHmac: string | null
  secretFingerprints: string[]
  rotationAttested: boolean
  dispositions: DispositionSummaryDto[]
  latestDisposition: DispositionSummaryDto | null
  remediationPlan: RemediationSummaryDto | null
  createdAt: string
}

export type BlockedControlItemDto = {
  id: string
  controlReason: string
  title: string
  summary: string
  guidance: string
}

export type DossierBucketsDto = {
  observed_facts: DossierFindingItemDto[]
  conditional_signals: DossierFindingItemDto[]
  cannot_determine: DossierFindingItemDto[]
  not_assessed: DossierFindingItemDto[]
  blocked_by_target_control: BlockedControlItemDto[]
}

export type DossierPageProps = {
  scan: {
    id: string
    targetId: string
    predecessorExecutionId: string | null
    targetLabel: string
    targetUrl: string
    status: string
    jurisdiction: string
    composedProfiles: string[]
    controlReason: string | null
    privacyPageStatus: number | null
    startedAt: string | null
    completedAt: string | null
    createdAt: string
  }
  pendingKeyRotationsCount: number
  fixPrSummary: FixPrSummaryDto
  rerunDiff: RerunDiffDto | null
  buckets: DossierBucketsDto
}
