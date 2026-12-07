import type ScanExecution from '#models/scan_execution'
import type Target from '#models/target'
import type {
  AuditsHubRepository,
  StoredDispositionRecord,
  StoredFindingRecord,
  StoredRemediationPlanRecord,
  StoredRotationAttestationRecord,
  StoredScanExecutionRecord,
  StoredTargetRecord,
  StoredTargetRepoBindingRecord,
  StoredWorkspaceRecord,
} from './audits_hub_repository.js'

function mapTarget(row: Target): StoredTargetRecord {
  return {
    id: row.id,
    workspaceId: row.workspaceId,
    url: row.url,
    kind: row.kind,
    verificationStatus: row.verificationStatus,
    demoSlug: row.demoSlug,
    createdAt: row.createdAt.toISO() ?? new Date().toISOString(),
  }
}

function mapScan(row: ScanExecution): StoredScanExecutionRecord {
  return {
    id: row.id,
    workspaceId: row.workspaceId,
    targetId: row.targetId,
    predecessorExecutionId: row.predecessorExecutionId ?? null,
    jurisdiction: row.jurisdiction,
    status: row.status,
    startedAt: row.startedAt?.toISO() ?? null,
    completedAt: row.completedAt?.toISO() ?? null,
    createdAt: row.createdAt.toISO() ?? new Date().toISOString(),
    summary: row.summary,
  }
}

export class LucidAuditsHubRepository implements AuditsHubRepository {
  async findWorkspaceById(workspaceId: string): Promise<StoredWorkspaceRecord | null> {
    const { default: Workspace } = await import('#models/workspace')
    const row = await Workspace.find(workspaceId)
    if (!row) return null
    return { id: row.id, name: row.name, slug: row.slug }
  }

  async listTargetsByWorkspace(workspaceId: string): Promise<StoredTargetRecord[]> {
    const { default: TargetModel } = await import('#models/target')
    const rows = await TargetModel.query()
      .where('workspaceId', workspaceId)
      .orderBy('createdAt', 'desc')
    return rows.map(mapTarget)
  }

  async findTargetById(targetId: string): Promise<StoredTargetRecord | null> {
    const { default: TargetModel } = await import('#models/target')
    const row = await TargetModel.find(targetId)
    return row ? mapTarget(row) : null
  }

  async listRepoBindingsByWorkspace(workspaceId: string): Promise<StoredTargetRepoBindingRecord[]> {
    const { default: TargetVerification } = await import('#models/target_verification')
    const rows = await TargetVerification.query()
      .where('workspaceId', workspaceId)
      .where('method', 'github_repo_binding')
      .where('status', 'verified')
      .whereNull('revokedAt')
      .orderBy('createdAt', 'desc')
    return rows.map((row) => ({
      targetId: row.targetId,
      workspaceId: row.workspaceId,
      token: row.token,
      createdAt: row.createdAt.toISO() ?? new Date().toISOString(),
    }))
  }

  async listScansByWorkspace(workspaceId: string): Promise<StoredScanExecutionRecord[]> {
    const { default: ScanExecutionModel } = await import('#models/scan_execution')
    const rows = await ScanExecutionModel.query()
      .where('workspaceId', workspaceId)
      .orderBy('createdAt', 'desc')
    return rows.map(mapScan)
  }

  async listScansByTarget(
    workspaceId: string,
    targetId: string
  ): Promise<StoredScanExecutionRecord[]> {
    const { default: ScanExecutionModel } = await import('#models/scan_execution')
    const rows = await ScanExecutionModel.query()
      .where('workspaceId', workspaceId)
      .where('targetId', targetId)
      .orderBy('createdAt', 'desc')
    return rows.map(mapScan)
  }

  async findScanById(scanExecutionId: string): Promise<StoredScanExecutionRecord | null> {
    const { default: ScanExecutionModel } = await import('#models/scan_execution')
    const row = await ScanExecutionModel.find(scanExecutionId)
    return row ? mapScan(row) : null
  }

  async listFindingsByScanIds(
    workspaceId: string,
    scanExecutionIds: readonly string[]
  ): Promise<StoredFindingRecord[]> {
    if (scanExecutionIds.length === 0) return []
    const { default: Finding } = await import('#models/finding')
    const rows = await Finding.query()
      .where('workspaceId', workspaceId)
      .whereIn('scanExecutionId', [...scanExecutionIds])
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

  async listDispositionsByFindingIds(
    workspaceId: string,
    findingIds: readonly string[]
  ): Promise<StoredDispositionRecord[]> {
    if (findingIds.length === 0) return []
    const { default: FindingDisposition } = await import('#models/finding_disposition')
    const rows = await FindingDisposition.query()
      .where('workspaceId', workspaceId)
      .whereIn('findingId', [...findingIds])
      .orderBy('createdAt', 'desc')
    return rows.map((row) => ({
      id: row.id,
      workspaceId: row.workspaceId,
      findingId: row.findingId,
      disposition: row.disposition,
      note: row.note,
      actorUserId: row.actorUserId,
      createdAt: row.createdAt.toISO() ?? new Date().toISOString(),
    }))
  }

  async listRotationAttestationsByWorkspace(
    workspaceId: string
  ): Promise<StoredRotationAttestationRecord[]> {
    const { default: SecretRotationAttestation } =
      await import('#models/secret_rotation_attestation')
    const rows = await SecretRotationAttestation.query().where('workspaceId', workspaceId)
    return rows.map((row) => ({
      targetId: row.targetId,
      workspaceId: row.workspaceId,
      secretFingerprintHmac: row.secretFingerprintHmac,
    }))
  }

  async listRemediationPlansByScanIds(
    workspaceId: string,
    scanExecutionIds: readonly string[]
  ): Promise<StoredRemediationPlanRecord[]> {
    if (scanExecutionIds.length === 0) return []
    const { default: RemediationPlan } = await import('#models/remediation_plan')
    const rows = await RemediationPlan.query()
      .where('workspaceId', workspaceId)
      .whereIn('scanExecutionId', [...scanExecutionIds])
      .orderBy('createdAt', 'desc')
    return rows.map((row) => ({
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
      proposedTests: row.proposedTests,
      createdAt: row.createdAt.toISO() ?? new Date().toISOString(),
    }))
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
