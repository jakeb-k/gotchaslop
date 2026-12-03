import type { DeletionResourceType } from '#models/deletion_event'
import type { AuditQueueDriver } from '../drivers/audit_queue_driver.js'
import { createArtifactStoreFromEnv, type ArtifactStore } from '../storage/artifact_store.js'
import {
  LucidPurgeRepository,
  type PurgeRepository,
  type PurgeScopeResult,
} from './purge_repositories.js'

const DEFAULT_BACKUP_RETENTION_DAYS = 30
const MS_PER_DAY = 24 * 60 * 60 * 1000

export interface PurgeOutcome {
  ok: boolean
  status: 'completed' | 'retry_pending' | 'not_found' | 'forbidden_workspace'
  deletionEventId: string | null
  deletedArtifactCount: number
  remainingStorageKeys: string[]
  backupExpiryAt: Date | null
}

export interface PurgeServiceOptions {
  backupRetentionDays?: number
  queueDriver?: Pick<AuditQueueDriver, 'cancel'>
}

/**
 * Contract C05: Retryable S3-first + PostgreSQL purge service logging non-PII
 * `deletion_events` with declared `backup_expiry_at` (default 30 days).
 */
export class PurgeService {
  private readonly backupRetentionDays: number
  private readonly queueDriver?: Pick<AuditQueueDriver, 'cancel'>

  constructor(
    private readonly repository: PurgeRepository = new LucidPurgeRepository(),
    private readonly artifactStore: ArtifactStore = createArtifactStoreFromEnv(),
    options: PurgeServiceOptions = {}
  ) {
    this.backupRetentionDays = options.backupRetentionDays ?? DEFAULT_BACKUP_RETENTION_DAYS
    this.queueDriver = options.queueDriver
  }

  async purgeScan(input: { workspaceId: string; scanExecutionId: string }): Promise<PurgeOutcome> {
    const scope = await this.repository.inspectScanScope(input.workspaceId, input.scanExecutionId)
    return this.executePurge({
      workspaceId: input.workspaceId,
      resourceType: 'scan_execution',
      resourceId: input.scanExecutionId,
      scope,
      deleteDbRecords: () =>
        this.repository.deleteScanRecords(input.workspaceId, input.scanExecutionId),
    })
  }

  async purgeTarget(input: { workspaceId: string; targetId: string }): Promise<PurgeOutcome> {
    const scope = await this.repository.inspectTargetScope(input.workspaceId, input.targetId)
    return this.executePurge({
      workspaceId: input.workspaceId,
      resourceType: 'target',
      resourceId: input.targetId,
      scope,
      deleteDbRecords: () => this.repository.deleteTargetRecords(input.workspaceId, input.targetId),
    })
  }

  private async cancelActiveJobs(
    resourceType: DeletionResourceType,
    resourceId: string,
    scope: PurgeScopeResult
  ): Promise<void> {
    if (!this.queueDriver) {
      return
    }
    const executionIds =
      scope.scanExecutionIds ?? (resourceType === 'scan_execution' ? [resourceId] : [])
    for (const scanExecutionId of executionIds) {
      await this.queueDriver.cancel(scanExecutionId)
    }
  }

  private async executePurge(params: {
    workspaceId: string
    resourceType: DeletionResourceType
    resourceId: string
    scope: PurgeScopeResult
    deleteDbRecords: () => Promise<void>
  }): Promise<PurgeOutcome> {
    if (!params.scope.found) {
      return {
        ok: false,
        status: 'not_found',
        deletionEventId: null,
        deletedArtifactCount: 0,
        remainingStorageKeys: [],
        backupExpiryAt: null,
      }
    }
    if (!params.scope.belongsToWorkspace) {
      return {
        ok: false,
        status: 'forbidden_workspace',
        deletionEventId: null,
        deletedArtifactCount: 0,
        remainingStorageKeys: [],
        backupExpiryAt: null,
      }
    }

    const now = new Date()
    const backupExpiryAt = new Date(now.getTime() + this.backupRetentionDays * MS_PER_DAY)
    await this.repository.upsertDeletionEvent({
      workspaceId: params.workspaceId,
      resourceType: params.resourceType,
      resourceId: params.resourceId,
      status: 'pending',
      backupExpiryAt,
      completedAt: null,
    })

    await this.cancelActiveJobs(params.resourceType, params.resourceId, params.scope)

    const deleteResult = await this.artifactStore.deleteObjects(params.scope.artifactStorageKeys)
    if (deleteResult.failedKeys.length > 0) {
      const retryEvent = await this.repository.upsertDeletionEvent({
        workspaceId: params.workspaceId,
        resourceType: params.resourceType,
        resourceId: params.resourceId,
        status: 'retry_pending',
        backupExpiryAt,
        completedAt: null,
      })
      return {
        ok: false,
        status: 'retry_pending',
        deletionEventId: retryEvent.id,
        deletedArtifactCount: deleteResult.deletedKeys.length,
        remainingStorageKeys: deleteResult.failedKeys.map((item) => item.key),
        backupExpiryAt,
      }
    }

    await params.deleteDbRecords()
    const completedEvent = await this.repository.upsertDeletionEvent({
      workspaceId: params.workspaceId,
      resourceType: params.resourceType,
      resourceId: params.resourceId,
      status: 'completed',
      backupExpiryAt,
      completedAt: new Date(),
    })

    return {
      ok: true,
      status: 'completed',
      deletionEventId: completedEvent.id,
      deletedArtifactCount: deleteResult.deletedKeys.length,
      remainingStorageKeys: [],
      backupExpiryAt,
    }
  }
}
