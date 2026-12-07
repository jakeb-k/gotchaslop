import type { FindingClassification, FindingSeverity } from '@gotchaslop/audit-engine'
import type { ProposedRegressionTest } from '@gotchaslop/audit-engine/remediation'
import type RemediationPlan from '#models/remediation_plan'
import { isSandboxRepositoryRef } from '../../github/github_token_policy.js'
import type {
  CreateRemediationPlanInput,
  LinkedRepoBindingContext,
  RemediationFindingContext,
  RemediationPlanRecord,
} from '../types.js'
import type { RemediationRepository } from './remediation_repository.js'

const VALID_CLASSIFICATIONS = new Set<FindingClassification>([
  'observed_fact',
  'conditional_signal',
  'cannot_determine',
  'not_assessed',
])

const VALID_SEVERITIES = new Set<FindingSeverity>(['critical', 'high', 'medium', 'low', 'info'])

const SANDBOX_OWNERS = new Set(['local-git', 'sandbox', 'gotchaslop-sandbox'])

function resolveSandboxFlag(
  owner: string,
  name: string,
  targetKind: 'synthetic_showcase' | 'external_url'
): boolean {
  if (targetKind !== 'synthetic_showcase') return false
  const sandboxOwner = SANDBOX_OWNERS.has(owner)
  return isSandboxRepositoryRef({
    owner,
    name,
    fullName: `${owner}/${name}`,
    isSandbox: sandboxOwner,
    providerKind: sandboxOwner ? 'local_sandbox' : 'github',
  })
}

function splitRepoTokenParts(token: string) {
  const [fullAndBranch = '', instPartRaw = ''] = token.slice('github:'.length).split('#inst=')
  const [fullName = '', defaultBranchRaw = ''] = fullAndBranch.split('@')
  const [owner = '', name = ''] = fullName.split('/')
  return {
    owner,
    name,
    defaultBranch: defaultBranchRaw.trim() || 'main',
    instPart: instPartRaw.trim(),
  }
}

export function parseRepoBindingToken(
  token: string,
  targetKind: 'synthetic_showcase' | 'external_url'
): LinkedRepoBindingContext | null {
  if (!token.startsWith('github:')) return null
  const { owner, name, defaultBranch, instPart } = splitRepoTokenParts(token)
  if (!owner || !name) return null

  const isSandbox = resolveSandboxFlag(owner, name, targetKind)
  if (!isSandbox && !instPart) return null

  return {
    owner,
    name,
    fullName: `${owner}/${name}`,
    defaultBranch,
    installationId: instPart || 'sandbox-installation',
    isSandbox,
    providerKind: isSandbox ? 'local_sandbox' : 'github',
  }
}

function parseProposedTests(raw: unknown): ProposedRegressionTest[] {
  if (Array.isArray(raw)) {
    return raw as ProposedRegressionTest[]
  }
  if (typeof raw === 'string' && raw.trim().length > 0) {
    try {
      const parsed = JSON.parse(raw) as unknown
      if (Array.isArray(parsed)) {
        return parsed as ProposedRegressionTest[]
      }
    } catch {
      return []
    }
  }
  return []
}

function serializePlan(row: RemediationPlan): RemediationPlanRecord {
  const proposedTests = parseProposedTests(row.proposedTests)
  return {
    id: row.id,
    workspaceId: row.workspaceId,
    scanExecutionId: row.scanExecutionId,
    findingId: row.findingId,
    confidenceLevel: row.confidenceLevel,
    regressionRiskTier: row.regressionRiskTier,
    status: row.status,
    prUrl: row.prUrl,
    prNumber: row.prNumber ?? null,
    branchName: row.branchName ?? null,
    builderPrompt: row.builderPrompt,
    proposedTests,
    createdAt: row.createdAt.toISO() ?? new Date().toISOString(),
    updatedAt: row.updatedAt?.toISO() ?? null,
  }
}

export class LucidRemediationRepository implements RemediationRepository {
  async findFindingContext(findingId: string): Promise<RemediationFindingContext | null> {
    const { default: Finding } = await import('#models/finding')
    const { default: ScanExecution } = await import('#models/scan_execution')
    const { default: Target } = await import('#models/target')
    const { default: TargetVerification } = await import('#models/target_verification')
    const { default: Workspace } = await import('#models/workspace')

    const finding = await Finding.find(findingId)
    if (!finding) return null

    const scan = await ScanExecution.find(finding.scanExecutionId)
    if (!scan) return null

    const target = await Target.find(scan.targetId)
    const workspace = await Workspace.find(finding.workspaceId)
    if (!target || !workspace) return null

    const bindingRow = await TargetVerification.query()
      .where('workspaceId', finding.workspaceId)
      .where('targetId', target.id)
      .where('method', 'github_repo_binding')
      .where('status', 'verified')
      .whereNull('revokedAt')
      .orderBy('createdAt', 'desc')
      .first()

    const classification: FindingClassification = VALID_CLASSIFICATIONS.has(
      finding.classification as FindingClassification
    )
      ? (finding.classification as FindingClassification)
      : 'cannot_determine'

    const severity: FindingSeverity = VALID_SEVERITIES.has(finding.severity as FindingSeverity)
      ? (finding.severity as FindingSeverity)
      : 'info'

    return {
      id: finding.id,
      workspaceId: finding.workspaceId,
      scanExecutionId: finding.scanExecutionId,
      targetId: target.id,
      targetUrl: target.url,
      targetKind: target.kind,
      workspaceExternalOnboardingEnabled: workspace.externalOnboardingEnabled === true,
      ruleId: finding.ruleId,
      ruleVersion: finding.ruleVersion,
      classification,
      severity,
      title: finding.title,
      summary: finding.summary,
      redactedEvidence: finding.redactedEvidence ?? {},
      secretFingerprintHmac: finding.secretFingerprintHmac,
      linkedRepo: bindingRow ? parseRepoBindingToken(bindingRow.token, target.kind) : null,
    }
  }

  async createPlan(input: CreateRemediationPlanInput): Promise<RemediationPlanRecord> {
    const { default: RemediationPlanModel } = await import('#models/remediation_plan')
    const created = await RemediationPlanModel.create({
      workspaceId: input.workspaceId,
      scanExecutionId: input.scanExecutionId,
      findingId: input.findingId,
      confidenceLevel: input.confidenceLevel,
      regressionRiskTier: input.regressionRiskTier,
      status: input.status,
      prUrl: input.prUrl,
      prNumber: input.prNumber,
      branchName: input.branchName,
      builderPrompt: input.builderPrompt,
      proposedTests: input.proposedTests,
    })
    return serializePlan(created)
  }

  async listPlansForFinding(
    workspaceId: string,
    findingId: string
  ): Promise<RemediationPlanRecord[]> {
    const { default: RemediationPlanModel } = await import('#models/remediation_plan')
    const rows = await RemediationPlanModel.query()
      .where('workspaceId', workspaceId)
      .where('findingId', findingId)
      .orderBy('createdAt', 'desc')
    return rows.map(serializePlan)
  }
}
