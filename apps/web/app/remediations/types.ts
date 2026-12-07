import type {
  AppFrameworkStack,
  AuditFinding,
  ConfidenceLevel,
  FindingClassification,
  FindingSeverity,
  JurisdictionProfile,
  RegressionRiskTier,
  RepoFileEntry,
} from '@gotchaslop/audit-engine'
import type {
  BuilderPlatformTarget,
  FixPrPlan,
  ProposedRegressionTest,
} from '@gotchaslop/audit-engine/remediation'

export const REMEDIATION_STATUSES = [
  'planned',
  'pr_opened',
  'draft_pr_opened',
  'regression_detected',
  'failed',
] as const

export type RemediationStatus = (typeof REMEDIATION_STATUSES)[number]

export interface LinkedRepoBindingContext {
  owner: string
  name: string
  fullName: string
  defaultBranch: string
  installationId: string
  isSandbox: boolean
  providerKind: 'local_sandbox' | 'github'
}

export interface RemediationFindingContext {
  id: string
  workspaceId: string
  scanExecutionId: string
  targetId: string
  targetUrl: string
  targetKind: 'synthetic_showcase' | 'external_url'
  workspaceExternalOnboardingEnabled: boolean
  ruleId: string
  ruleVersion: string
  classification: FindingClassification
  severity: FindingSeverity
  title: string
  summary: string
  redactedEvidence: Record<string, unknown>
  secretFingerprintHmac: string | null
  linkedRepo: LinkedRepoBindingContext | null
}

export interface RemediationPlanRecord {
  id: string
  workspaceId: string
  scanExecutionId: string
  findingId: string
  confidenceLevel: ConfidenceLevel | string
  regressionRiskTier: RegressionRiskTier | string
  status: RemediationStatus | string
  prUrl: string | null
  prNumber: number | null
  branchName: string | null
  builderPrompt: string
  proposedTests: ProposedRegressionTest[]
  createdAt: string
  updatedAt: string | null
}

export interface CreateRemediationPlanInput {
  workspaceId: string
  scanExecutionId: string
  findingId: string
  confidenceLevel: string
  regressionRiskTier: string
  status: RemediationStatus
  prUrl: string | null
  prNumber: number | null
  branchName: string | null
  builderPrompt: string
  proposedTests: ProposedRegressionTest[]
}

export interface RemediationPlanRequestOptions {
  platform?: BuilderPlatformTarget | string | null
  framework?: AppFrameworkStack | string | null
  hasCiWorkflows?: boolean
  baseBranch?: string
  files?: readonly RepoFileEntry[]
}

export type RemediationErrorCode =
  | 'finding_not_found'
  | 'forbidden_workspace'
  | 'repository_not_linked'
  | 'external_github_onboarding_disabled'
  | 'no_automated_patches_available'
  | 'github_pr_creation_failed'
  | 'github_app_not_configured'
  | 'forbidden_workflows_write_permission'
  | 'forbidden_analysis_permission'
  | 'forbidden_pr_write_permission'

export type PlanRemediationOutcome =
  | {
      ok: true
      remediationPlan: RemediationPlanRecord
      fixPrPlan: FixPrPlan
    }
  | {
      ok: false
      status: 403 | 404 | 422
      error: RemediationErrorCode
    }

export type CreatePrRemediationOutcome =
  | {
      ok: true
      idempotent?: boolean
      remediationPlan: RemediationPlanRecord
      fixPrPlan: FixPrPlan
      pr: {
        prUrl: string
        prNumber: number
        branchName: string
        commitSha: string
        isDraft: boolean
      }
    }
  | {
      ok: false
      status: 403 | 404 | 422 | 502 | 503
      error: RemediationErrorCode
      remediationPlan?: RemediationPlanRecord
    }

export type ListRemediationsOutcome =
  | {
      ok: true
      remediations: RemediationPlanRecord[]
    }
  | {
      ok: false
      status: 403 | 404
      error: 'finding_not_found' | 'forbidden_workspace'
    }

function resolveJurisdiction(raw: unknown): JurisdictionProfile {
  return raw === 'US-Federal' || raw === 'US-CA' ? raw : 'AU'
}

function resolveConfidence(raw: unknown): ConfidenceLevel {
  if (raw === 'high_deterministic_ast' || raw === 'low_contextual') return raw
  return 'medium_heuristic'
}

function resolveRiskTier(raw: unknown): RegressionRiskTier {
  if (raw === 'low_deterministic' || raw === 'high_draft_manual') return raw
  return 'medium_assisted'
}

function collectFindingFingerprints(
  secretFingerprintHmac: string | null,
  rawList: unknown
): string[] {
  const fingerprints = new Set<string>()
  if (secretFingerprintHmac) fingerprints.add(secretFingerprintHmac)
  if (!Array.isArray(rawList)) return [...fingerprints]
  for (const item of rawList) {
    if (typeof item === 'string' && item.length > 0) fingerprints.add(item)
  }
  return [...fingerprints]
}

function asStringOr(val: unknown, fallback: string): string {
  return typeof val === 'string' ? val : fallback
}

export function reconstructAuditFinding(ctx: RemediationFindingContext): AuditFinding {
  const ev = ctx.redactedEvidence ?? {}
  const ruleObj = (typeof ev.rule === 'object' && ev.rule !== null ? ev.rule : {}) as Record<
    string,
    unknown
  >

  return {
    id: ctx.id,
    rule: {
      id: ctx.ruleId,
      version: ctx.ruleVersion,
      sourceCitation: asStringOr(ruleObj.sourceCitation, 'GotchaSlop Rule'),
      sourceEffectiveDate: asStringOr(ruleObj.sourceEffectiveDate, '2026-01-01'),
      jurisdiction: resolveJurisdiction(ruleObj.jurisdiction),
      exclusions: Array.isArray(ruleObj.exclusions)
        ? ruleObj.exclusions.filter((x): x is string => typeof x === 'string')
        : [],
      evidenceBoundary: asStringOr(ruleObj.evidenceBoundary, 'Redacted finding evidence.'),
    },
    classification: ctx.classification,
    severity: ctx.severity,
    title: ctx.title,
    summary: ctx.summary,
    evidenceSnippet: asStringOr(ev.evidenceSnippet, ''),
    location: typeof ev.location === 'string' ? ev.location : undefined,
    confidenceLevel: resolveConfidence(ev.confidenceLevel),
    regressionRiskTier: resolveRiskTier(ev.regressionRiskTier),
    secretFingerprints: collectFindingFingerprints(
      ctx.secretFingerprintHmac,
      ev.secretFingerprints
    ),
  }
}
