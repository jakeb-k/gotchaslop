import type { StoredFindingRecord } from '../../audits/repositories/audits_hub_repository.js'
import type { RerunDiffRepository, RerunDiffScanRecord } from './rerun_diff_repository.js'

export class LucidRerunDiffRepository implements RerunDiffRepository {
  async findScanById(scanExecutionId: string): Promise<RerunDiffScanRecord | null> {
    const { default: ScanExecution } = await import('#models/scan_execution')
    const row = await ScanExecution.find(scanExecutionId)
    if (!row) return null
    return {
      id: row.id,
      workspaceId: row.workspaceId,
      targetId: row.targetId,
      predecessorExecutionId: row.predecessorExecutionId ?? null,
      status: row.status,
      jurisdiction: row.jurisdiction,
      completedAt: row.completedAt?.toISO() ?? null,
      createdAt: row.createdAt.toISO() ?? new Date().toISOString(),
    }
  }

  async listFindingsByScanId(
    workspaceId: string,
    scanExecutionId: string
  ): Promise<StoredFindingRecord[]> {
    const { default: Finding } = await import('#models/finding')
    const rows = await Finding.query()
      .where('workspaceId', workspaceId)
      .where('scanExecutionId', scanExecutionId)
      .orderBy('createdAt', 'asc')
    return rows.map((row) => ({
      id: row.id,
      workspaceId: row.workspaceId,
      scanExecutionId: row.scanExecutionId,
      ruleId: row.ruleId,
      ruleVersion: row.ruleVersion,
      classification: row.classification,
      severity: row.severity,
      title: row.title,
      summary: row.summary,
      redactedEvidence: row.redactedEvidence ?? {},
      secretFingerprintHmac: row.secretFingerprintHmac,
      createdAt: row.createdAt.toISO() ?? new Date().toISOString(),
    }))
  }

  async listAttestedFingerprints(workspaceId: string, targetId: string): Promise<string[]> {
    const { default: SecretRotationAttestation } =
      await import('#models/secret_rotation_attestation')
    const rows = await SecretRotationAttestation.query()
      .where('workspaceId', workspaceId)
      .where('targetId', targetId)
    return rows.map((row) => row.secretFingerprintHmac)
  }

  async markPlansRegressionDetected(
    workspaceId: string,
    scanExecutionIds: readonly string[]
  ): Promise<number> {
    if (scanExecutionIds.length === 0) return 0
    const { default: RemediationPlan } = await import('#models/remediation_plan')
    const result = await RemediationPlan.query()
      .where('workspaceId', workspaceId)
      .whereIn('scanExecutionId', [...scanExecutionIds])
      .whereNotIn('status', ['failed', 'regression_detected'])
      .update({ status: 'regression_detected', updated_at: new Date() })
    return Array.isArray(result) ? result.length : Number(result ?? 0)
  }
}
