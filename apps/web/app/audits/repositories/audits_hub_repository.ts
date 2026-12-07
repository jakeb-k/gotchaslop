import type { DispositionStatus } from '../../dispositions/types.js'

export interface StoredWorkspaceRecord {
  id: string
  name: string
  slug: string
}

export interface StoredTargetRecord {
  id: string
  workspaceId: string
  url: string
  kind: 'synthetic_showcase' | 'external_url'
  verificationStatus: 'pre_authorized' | 'unverified' | 'verified' | 'revoked'
  demoSlug: string | null
  createdAt: string
}

export interface StoredTargetRepoBindingRecord {
  targetId: string
  workspaceId: string
  token: string
  createdAt?: string
}

export interface StoredScanExecutionRecord {
  id: string
  workspaceId: string
  targetId: string
  predecessorExecutionId?: string | null
  jurisdiction: string
  status: string
  startedAt: string | null
  completedAt: string | null
  createdAt: string
  summary: Record<string, unknown> | null
}

export interface StoredFindingRecord {
  id: string
  workspaceId: string
  scanExecutionId: string
  ruleId: string
  ruleVersion: string
  classification: string
  severity: string
  title: string
  summary: string
  redactedEvidence: Record<string, unknown>
  secretFingerprintHmac: string | null
  createdAt: string
}

export interface StoredDispositionRecord {
  id: string
  workspaceId: string
  findingId: string
  disposition: DispositionStatus
  note: string | null
  actorUserId: number | null
  createdAt: string
}

export interface StoredRotationAttestationRecord {
  targetId: string
  workspaceId: string
  secretFingerprintHmac: string
}

export interface StoredRemediationPlanRecord {
  id: string
  workspaceId: string
  scanExecutionId: string
  findingId: string
  confidenceLevel: string
  regressionRiskTier: string
  status: string
  prUrl: string | null
  prNumber?: number | null
  branchName?: string | null
  builderPrompt?: string
  proposedTests?: unknown
  createdAt: string
}

export interface AuditsHubRepository {
  findWorkspaceById(workspaceId: string): Promise<StoredWorkspaceRecord | null>
  listTargetsByWorkspace(workspaceId: string): Promise<StoredTargetRecord[]>
  findTargetById(targetId: string): Promise<StoredTargetRecord | null>
  listRepoBindingsByWorkspace(workspaceId: string): Promise<StoredTargetRepoBindingRecord[]>
  listScansByWorkspace(workspaceId: string): Promise<StoredScanExecutionRecord[]>
  listScansByTarget(workspaceId: string, targetId: string): Promise<StoredScanExecutionRecord[]>
  findScanById(scanExecutionId: string): Promise<StoredScanExecutionRecord | null>
  listFindingsByScanIds(
    workspaceId: string,
    scanExecutionIds: readonly string[]
  ): Promise<StoredFindingRecord[]>
  listDispositionsByFindingIds(
    workspaceId: string,
    findingIds: readonly string[]
  ): Promise<StoredDispositionRecord[]>
  listRotationAttestationsByWorkspace(
    workspaceId: string
  ): Promise<StoredRotationAttestationRecord[]>
  listRemediationPlansByScanIds(
    workspaceId: string,
    scanExecutionIds: readonly string[]
  ): Promise<StoredRemediationPlanRecord[]>
  markPlansRegressionDetected?(
    workspaceId: string,
    scanExecutionIds: readonly string[]
  ): Promise<number>
}

export class InMemoryAuditsHubRepository implements AuditsHubRepository {
  readonly workspaces = new Map<string, StoredWorkspaceRecord>()
  readonly targets = new Map<string, StoredTargetRecord>()
  readonly repoBindings: StoredTargetRepoBindingRecord[] = []
  readonly scans = new Map<string, StoredScanExecutionRecord>()
  readonly findings: StoredFindingRecord[] = []
  readonly dispositions: StoredDispositionRecord[] = []
  readonly attestations: StoredRotationAttestationRecord[] = []
  readonly remediationPlans: StoredRemediationPlanRecord[] = []

  async findWorkspaceById(workspaceId: string): Promise<StoredWorkspaceRecord | null> {
    return this.workspaces.get(workspaceId) ?? null
  }

  async listTargetsByWorkspace(workspaceId: string): Promise<StoredTargetRecord[]> {
    return [...this.targets.values()]
      .filter((t) => t.workspaceId === workspaceId)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
  }

  async findTargetById(targetId: string): Promise<StoredTargetRecord | null> {
    return this.targets.get(targetId) ?? null
  }

  async listRepoBindingsByWorkspace(workspaceId: string): Promise<StoredTargetRepoBindingRecord[]> {
    return this.repoBindings
      .filter((b) => b.workspaceId === workspaceId)
      .sort((a, b) => (b.createdAt ?? '').localeCompare(a.createdAt ?? ''))
  }

  async listScansByWorkspace(workspaceId: string): Promise<StoredScanExecutionRecord[]> {
    return [...this.scans.values()]
      .filter((s) => s.workspaceId === workspaceId)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
  }

  async listScansByTarget(
    workspaceId: string,
    targetId: string
  ): Promise<StoredScanExecutionRecord[]> {
    return [...this.scans.values()]
      .filter((s) => s.workspaceId === workspaceId && s.targetId === targetId)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
  }

  async findScanById(scanExecutionId: string): Promise<StoredScanExecutionRecord | null> {
    return this.scans.get(scanExecutionId) ?? null
  }

  async listFindingsByScanIds(
    workspaceId: string,
    scanExecutionIds: readonly string[]
  ): Promise<StoredFindingRecord[]> {
    const idSet = new Set(scanExecutionIds)
    return this.findings.filter(
      (f) => f.workspaceId === workspaceId && idSet.has(f.scanExecutionId)
    )
  }

  async listDispositionsByFindingIds(
    workspaceId: string,
    findingIds: readonly string[]
  ): Promise<StoredDispositionRecord[]> {
    const idSet = new Set(findingIds)
    return this.dispositions
      .filter((d) => d.workspaceId === workspaceId && idSet.has(d.findingId))
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
  }

  async listRotationAttestationsByWorkspace(
    workspaceId: string
  ): Promise<StoredRotationAttestationRecord[]> {
    return this.attestations.filter((a) => a.workspaceId === workspaceId)
  }

  async listRemediationPlansByScanIds(
    workspaceId: string,
    scanExecutionIds: readonly string[]
  ): Promise<StoredRemediationPlanRecord[]> {
    const idSet = new Set(scanExecutionIds)
    return this.remediationPlans
      .filter((p) => p.workspaceId === workspaceId && idSet.has(p.scanExecutionId))
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
  }

  async markPlansRegressionDetected(
    workspaceId: string,
    scanExecutionIds: readonly string[]
  ): Promise<number> {
    const idSet = new Set(scanExecutionIds)
    let updated = 0
    for (const plan of this.remediationPlans) {
      if (
        plan.workspaceId === workspaceId &&
        idSet.has(plan.scanExecutionId) &&
        plan.status !== 'failed' &&
        plan.status !== 'regression_detected'
      ) {
        plan.status = 'regression_detected'
        updated += 1
      }
    }
    return updated
  }
}
