import type { ClaimedAuditJob } from '../drivers/queue_types.js'
import type { ArtifactStore } from '../storage/artifact_store.js'
import type { FindingPersistenceService } from './finding_persistence_service.js'
import type { TerminalScanStatus } from './scan_completion_service.js'

export interface AuditJobProcessorResult {
  targetStatus: TerminalScanStatus
  countsByClassification: Record<string, number>
  countsBySeverity: Record<string, number>
  summaryExtra?: Record<string, unknown>
}

export type AuditJobProcessor = (job: ClaimedAuditJob) => Promise<AuditJobProcessorResult>

/**
 * Default AuditJobProcessor collecting target evidence, storing redacted artifacts,
 * and mapping collector status to a terminal scan status.
 */
export function buildDefaultAuditProcessor(
  artifactStore: ArtifactStore,
  findingPersistence: FindingPersistenceService
): AuditJobProcessor {
  return async (job) => {
    const { collectUrl } = await import('@gotchaslop/audit-engine/collector')
    const evidence = await collectUrl(job.payload.targetUrl)

    const storageKey = `workspaces/${job.workspaceId}/scans/${job.scanExecutionId}/evidence.json`
    const stored = await artifactStore.putRedactedArtifact({
      workspaceId: job.workspaceId,
      scanExecutionId: job.scanExecutionId,
      targetId: job.payload.targetId,
      kind: 'collected_evidence',
      storageKey,
      contentType: 'application/json',
      payload: evidence as unknown as Record<string, unknown>,
    })

    await findingPersistence.recordArtifactRef({
      workspaceId: job.workspaceId,
      scanExecutionId: job.scanExecutionId,
      kind: 'collected_evidence',
      storageKey: stored.storageKey,
      contentType: stored.contentType,
      byteSize: stored.byteSize,
      sha256: stored.sha256,
    })

    const targetStatus: TerminalScanStatus =
      evidence.status === 'incomplete_blocked_by_control'
        ? 'incomplete_blocked_by_control'
        : evidence.status === 'ok'
          ? 'completed'
          : 'failed'

    return {
      targetStatus,
      countsByClassification: {},
      countsBySeverity: {},
      summaryExtra: {
        collectorStatus: evidence.status,
        controlReason: evidence.controlReason ?? null,
      },
    }
  }
}
