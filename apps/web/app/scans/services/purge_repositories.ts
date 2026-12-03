import { randomUUID } from 'node:crypto'
import type { DeletionEventStatus, DeletionResourceType } from '#models/deletion_event'
import { createLucidSqlExecutor } from '../drivers/lucid_audit_job_store.js'
import type { SqlTransactionExecutor } from '../drivers/queue_types.js'

export interface PurgeScopeResult {
  found: boolean
  belongsToWorkspace: boolean
  artifactStorageKeys: string[]
  scanExecutionIds?: string[]
}

export interface PurgeDeletionEventRecord {
  id: string
  workspaceId: string | null
  resourceType: DeletionResourceType
  resourceId: string
  status: DeletionEventStatus
  backupExpiryAt: Date
  completedAt: Date | null
  createdAt: Date
}

export interface UpsertDeletionEventInput {
  workspaceId: string
  resourceType: DeletionResourceType
  resourceId: string
  status: DeletionEventStatus
  backupExpiryAt: Date
  completedAt: Date | null
}

export interface PurgeRepository {
  inspectScanScope(workspaceId: string, scanExecutionId: string): Promise<PurgeScopeResult>
  inspectTargetScope(workspaceId: string, targetId: string): Promise<PurgeScopeResult>
  upsertDeletionEvent(input: UpsertDeletionEventInput): Promise<PurgeDeletionEventRecord>
  deleteScanRecords(workspaceId: string, scanExecutionId: string): Promise<void>
  deleteTargetRecords(workspaceId: string, targetId: string): Promise<void>
}

/**
 * PostgreSQL PurgeRepository strictly scoping all lookups and deletes to `workspaceId`.
 */
export class LucidPurgeRepository implements PurgeRepository {
  constructor(private readonly executor: SqlTransactionExecutor = createLucidSqlExecutor()) {}

  async inspectScanScope(workspaceId: string, scanExecutionId: string): Promise<PurgeScopeResult> {
    const scanRes = await this.executor.rawQuery<{ workspace_id: string }>(
      `SELECT workspace_id FROM scan_executions WHERE id = ?`,
      [scanExecutionId]
    )
    const row = scanRes.rows[0]
    if (!row) {
      return { found: false, belongsToWorkspace: false, artifactStorageKeys: [] }
    }
    if (row.workspace_id !== workspaceId) {
      return { found: true, belongsToWorkspace: false, artifactStorageKeys: [] }
    }

    const artifactsRes = await this.executor.rawQuery<{ storage_key: string }>(
      `SELECT storage_key FROM artifact_refs WHERE workspace_id = ? AND scan_execution_id = ?`,
      [workspaceId, scanExecutionId]
    )
    return {
      found: true,
      belongsToWorkspace: true,
      artifactStorageKeys: artifactsRes.rows.map((item) => item.storage_key),
      scanExecutionIds: [scanExecutionId],
    }
  }

  async inspectTargetScope(workspaceId: string, targetId: string): Promise<PurgeScopeResult> {
    const targetRes = await this.executor.rawQuery<{ workspace_id: string }>(
      `SELECT workspace_id FROM targets WHERE id = ?`,
      [targetId]
    )
    const row = targetRes.rows[0]
    if (!row) {
      return { found: false, belongsToWorkspace: false, artifactStorageKeys: [] }
    }
    if (row.workspace_id !== workspaceId) {
      return { found: true, belongsToWorkspace: false, artifactStorageKeys: [] }
    }

    const executionsRes = await this.executor.rawQuery<{ id: string }>(
      `SELECT id FROM scan_executions WHERE workspace_id = ? AND target_id = ?`,
      [workspaceId, targetId]
    )
    const artifactsRes = await this.executor.rawQuery<{ storage_key: string }>(
      `SELECT ar.storage_key
       FROM artifact_refs ar
       INNER JOIN scan_executions se ON se.id = ar.scan_execution_id
       WHERE ar.workspace_id = ? AND se.workspace_id = ? AND se.target_id = ?`,
      [workspaceId, workspaceId, targetId]
    )
    return {
      found: true,
      belongsToWorkspace: true,
      artifactStorageKeys: artifactsRes.rows.map((item) => item.storage_key),
      scanExecutionIds: executionsRes.rows.map((item) => item.id),
    }
  }

  async upsertDeletionEvent(input: UpsertDeletionEventInput): Promise<PurgeDeletionEventRecord> {
    return this.executor.transaction(async (tx) => {
      const existing = await tx.rawQuery<{ id: string; created_at: Date | string }>(
        `SELECT id, created_at
         FROM deletion_events
         WHERE workspace_id = ? AND resource_type = ? AND resource_id = ? AND status <> 'completed'
         ORDER BY created_at DESC
         LIMIT 1
         FOR UPDATE`,
        [input.workspaceId, input.resourceType, input.resourceId]
      )
      const row = existing.rows[0]
      if (row) {
        await tx.rawQuery(
          `UPDATE deletion_events SET status = ?, backup_expiry_at = ?, completed_at = ? WHERE id = ?`,
          [input.status, input.backupExpiryAt, input.completedAt, row.id]
        )
        return {
          ...input,
          id: row.id,
          createdAt: new Date(row.created_at),
        }
      }

      const id = randomUUID()
      const createdAt = new Date()
      await tx.rawQuery(
        `INSERT INTO deletion_events (
          id, workspace_id, resource_type, resource_id, status, backup_expiry_at, completed_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          id,
          input.workspaceId,
          input.resourceType,
          input.resourceId,
          input.status,
          input.backupExpiryAt,
          input.completedAt,
          createdAt,
        ]
      )
      return { ...input, id, createdAt }
    })
  }

  async deleteScanRecords(workspaceId: string, scanExecutionId: string): Promise<void> {
    await this.executor.transaction(async (tx) => {
      await tx.rawQuery(
        `DELETE FROM artifact_refs WHERE workspace_id = ? AND scan_execution_id = ?`,
        [workspaceId, scanExecutionId]
      )
      await tx.rawQuery(`DELETE FROM findings WHERE workspace_id = ? AND scan_execution_id = ?`, [
        workspaceId,
        scanExecutionId,
      ])
      await tx.rawQuery(`DELETE FROM audit_jobs WHERE workspace_id = ? AND scan_execution_id = ?`, [
        workspaceId,
        scanExecutionId,
      ])
      await tx.rawQuery(`DELETE FROM scan_executions WHERE id = ? AND workspace_id = ?`, [
        scanExecutionId,
        workspaceId,
      ])
    })
  }

  async deleteTargetRecords(workspaceId: string, targetId: string): Promise<void> {
    await this.executor.transaction(async (tx) => {
      await tx.rawQuery(`DELETE FROM targets WHERE id = ? AND workspace_id = ?`, [
        targetId,
        workspaceId,
      ])
    })
  }
}

export interface InMemoryPurgeState {
  targets: Map<string, { id: string; workspaceId: string }>
  scanExecutions: Map<string, { id: string; workspaceId: string; targetId: string }>
  artifactRefs: Array<{
    id: string
    workspaceId: string
    scanExecutionId: string
    storageKey: string
  }>
  findings: Array<{ id: string; workspaceId: string; scanExecutionId: string }>
  auditJobs: Array<{ id: string; workspaceId: string; scanExecutionId: string }>
  deletionEvents: PurgeDeletionEventRecord[]
}

/**
 * In-memory PurgeRepository for K07 retryable purge verification.
 */
export class InMemoryPurgeRepository implements PurgeRepository {
  constructor(readonly state: InMemoryPurgeState) {}

  async inspectScanScope(workspaceId: string, scanExecutionId: string): Promise<PurgeScopeResult> {
    const execution = this.state.scanExecutions.get(scanExecutionId)
    if (!execution) {
      return { found: false, belongsToWorkspace: false, artifactStorageKeys: [] }
    }
    if (execution.workspaceId !== workspaceId) {
      return { found: true, belongsToWorkspace: false, artifactStorageKeys: [] }
    }
    const keys = this.state.artifactRefs
      .filter((ref) => ref.workspaceId === workspaceId && ref.scanExecutionId === scanExecutionId)
      .map((ref) => ref.storageKey)
    return {
      found: true,
      belongsToWorkspace: true,
      artifactStorageKeys: keys,
      scanExecutionIds: [scanExecutionId],
    }
  }

  async inspectTargetScope(workspaceId: string, targetId: string): Promise<PurgeScopeResult> {
    const target = this.state.targets.get(targetId)
    if (!target) {
      return { found: false, belongsToWorkspace: false, artifactStorageKeys: [] }
    }
    if (target.workspaceId !== workspaceId) {
      return { found: true, belongsToWorkspace: false, artifactStorageKeys: [] }
    }
    const execIds = new Set(
      [...this.state.scanExecutions.values()]
        .filter((se) => se.workspaceId === workspaceId && se.targetId === targetId)
        .map((se) => se.id)
    )
    const keys = this.state.artifactRefs
      .filter((ref) => ref.workspaceId === workspaceId && execIds.has(ref.scanExecutionId))
      .map((ref) => ref.storageKey)
    return {
      found: true,
      belongsToWorkspace: true,
      artifactStorageKeys: keys,
      scanExecutionIds: [...execIds],
    }
  }

  async upsertDeletionEvent(input: UpsertDeletionEventInput): Promise<PurgeDeletionEventRecord> {
    const existing = this.state.deletionEvents.find(
      (event) =>
        event.workspaceId === input.workspaceId &&
        event.resourceType === input.resourceType &&
        event.resourceId === input.resourceId &&
        event.status !== 'completed'
    )
    if (existing) {
      existing.status = input.status
      existing.backupExpiryAt = input.backupExpiryAt
      existing.completedAt = input.completedAt
      return existing
    }

    const created: PurgeDeletionEventRecord = {
      ...input,
      id: randomUUID(),
      createdAt: new Date(),
    }
    this.state.deletionEvents.push(created)
    return created
  }

  async deleteScanRecords(workspaceId: string, scanExecutionId: string): Promise<void> {
    const removeFrom = <T extends { workspaceId: string; scanExecutionId: string }>(list: T[]) => {
      for (let i = list.length - 1; i >= 0; i -= 1) {
        if (list[i]!.workspaceId === workspaceId && list[i]!.scanExecutionId === scanExecutionId) {
          list.splice(i, 1)
        }
      }
    }
    removeFrom(this.state.artifactRefs)
    removeFrom(this.state.findings)
    removeFrom(this.state.auditJobs)

    const execution = this.state.scanExecutions.get(scanExecutionId)
    if (execution && execution.workspaceId === workspaceId) {
      this.state.scanExecutions.delete(scanExecutionId)
    }
  }

  async deleteTargetRecords(workspaceId: string, targetId: string): Promise<void> {
    const target = this.state.targets.get(targetId)
    if (!target || target.workspaceId !== workspaceId) {
      return
    }
    const executionIds = [...this.state.scanExecutions.values()]
      .filter((se) => se.workspaceId === workspaceId && se.targetId === targetId)
      .map((se) => se.id)
    for (const executionId of executionIds) {
      await this.deleteScanRecords(workspaceId, executionId)
    }
    this.state.targets.delete(targetId)
  }
}
