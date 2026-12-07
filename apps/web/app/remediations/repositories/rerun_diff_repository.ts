import type { StoredFindingRecord } from '../../audits/repositories/audits_hub_repository.js'
import type { RemediationPlanRecord } from '../types.js'

export interface RerunDiffScanRecord {
  id: string
  workspaceId: string
  targetId: string
  predecessorExecutionId: string | null
  status: string
  jurisdiction: string
  completedAt: string | null
  createdAt: string
}

export interface RerunDiffRepository {
  findScanById(scanExecutionId: string): Promise<RerunDiffScanRecord | null>
  listFindingsByScanId(workspaceId: string, scanExecutionId: string): Promise<StoredFindingRecord[]>
  listAttestedFingerprints(workspaceId: string, targetId: string): Promise<string[]>
  markPlansRegressionDetected(
    workspaceId: string,
    scanExecutionIds: readonly string[]
  ): Promise<number>
}

export class InMemoryRerunDiffRepository implements RerunDiffRepository {
  readonly scans = new Map<string, RerunDiffScanRecord>()
  readonly findings: StoredFindingRecord[] = []
  readonly attestations: Array<{
    workspaceId: string
    targetId: string
    secretFingerprintHmac: string
  }> = []
  readonly remediationPlans: RemediationPlanRecord[] = []

  async findScanById(scanExecutionId: string): Promise<RerunDiffScanRecord | null> {
    const found = this.scans.get(scanExecutionId)
    return found ? { ...found } : null
  }

  async listFindingsByScanId(
    workspaceId: string,
    scanExecutionId: string
  ): Promise<StoredFindingRecord[]> {
    return this.findings.filter(
      (f) => f.workspaceId === workspaceId && f.scanExecutionId === scanExecutionId
    )
  }

  async listAttestedFingerprints(workspaceId: string, targetId: string): Promise<string[]> {
    return this.attestations
      .filter((a) => a.workspaceId === workspaceId && a.targetId === targetId)
      .map((a) => a.secretFingerprintHmac)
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
        plan.updatedAt = new Date().toISOString()
        updated += 1
      }
    }
    return updated
  }
}
