import type { RawQueryBindings } from '@adonisjs/lucid/types/querybuilder'
import type { AuditJobPayload } from '@gotchaslop/audit-engine'
import type {
  AuditJobQueueStore,
  ClaimedAuditJob,
  FailJobOutcome,
  InsertAuditJobInput,
  ResolvedClaimOptions,
  SqlBinding,
  SqlQueryClient,
  SqlQueryResult,
  SqlTransactionExecutor,
} from './queue_types.js'

export const INSERT_AUDIT_JOB_SQL = `
INSERT INTO audit_jobs (
  id, workspace_id, scan_execution_id, status, payload, attempts, max_attempts, available_at, created_at, updated_at
) VALUES (?, ?, ?, 'queued', ?::jsonb, 0, ?, ?, ?, ?)
`.trim()

export const CLAIM_COORDINATOR_ADVISORY_LOCK_SQL = 'SELECT pg_advisory_xact_lock(74291001)'

export const COUNT_GLOBAL_RUNNING_SQL = `
SELECT COUNT(*)::int AS active_count
FROM audit_jobs
WHERE status = 'running'
`.trim()

export const CLAIM_NEXT_JOB_SKIP_LOCKED_SQL = `
SELECT id, workspace_id, scan_execution_id, payload, attempts, max_attempts
FROM audit_jobs
WHERE status = 'queued'
  AND available_at <= NOW()
  AND (
    SELECT COUNT(*)::int
    FROM audit_jobs AS active_ws
    WHERE active_ws.workspace_id = audit_jobs.workspace_id
      AND active_ws.status = 'running'
  ) < ?
ORDER BY available_at ASC, created_at ASC
LIMIT 1
FOR UPDATE SKIP LOCKED
`.trim()

export const LOCK_CLAIMED_JOB_SQL = `
UPDATE audit_jobs
SET status = 'running',
    attempts = attempts + 1,
    locked_at = ?,
    locked_by = ?,
    updated_at = ?
WHERE id = ? AND status = 'queued'
RETURNING id, workspace_id, scan_execution_id, payload, attempts, max_attempts, locked_at, locked_by
`.trim()

export const MARK_EXECUTION_RUNNING_SQL = `
UPDATE scan_executions
SET status = 'running',
    started_at = COALESCE(started_at, ?)
WHERE id = ? AND status = 'queued'
`.trim()

interface ClaimRow {
  id: string
  workspace_id: string
  scan_execution_id: string
  payload: AuditJobPayload | string
  attempts: number
  max_attempts: number
  locked_at?: Date | string
  locked_by?: string
}

function parsePayload(raw: AuditJobPayload | string): AuditJobPayload {
  return typeof raw === 'string' ? (JSON.parse(raw) as AuditJobPayload) : raw
}

function normalizeRawResult<Row>(raw: unknown): SqlQueryResult<Row> {
  const record = (raw ?? {}) as { rows?: Row[]; rowCount?: number }
  const rows = Array.isArray(record.rows) ? record.rows : []
  return {
    rows,
    rowCount: typeof record.rowCount === 'number' ? record.rowCount : rows.length,
  }
}

export function createLucidSqlExecutor(): SqlTransactionExecutor {
  return {
    async transaction<T>(callback: (client: SqlQueryClient) => Promise<T>): Promise<T> {
      const { default: db } = await import('@adonisjs/lucid/services/db')
      return db.transaction(async (trx) => {
        const client: SqlQueryClient = {
          async rawQuery<Row = Record<string, unknown>>(
            sql: string,
            bindings: readonly SqlBinding[] = []
          ) {
            const res = await trx.rawQuery(sql, bindings as unknown as RawQueryBindings)
            return normalizeRawResult<Row>(res)
          },
        }
        return callback(client)
      })
    },
    async rawQuery<Row = Record<string, unknown>>(
      sql: string,
      bindings: readonly SqlBinding[] = []
    ) {
      const { default: db } = await import('@adonisjs/lucid/services/db')
      const res = await db.rawQuery(sql, bindings as unknown as RawQueryBindings)
      return normalizeRawResult<Row>(res)
    },
  }
}

/**
 * PostgreSQL-backed AuditJobQueueStore using `FOR UPDATE SKIP LOCKED`.
 */
export class LucidAuditJobQueueStore implements AuditJobQueueStore {
  constructor(private readonly executor: SqlTransactionExecutor = createLucidSqlExecutor()) {}

  async insertJob(input: InsertAuditJobInput): Promise<{ jobId: string }> {
    const now = new Date()
    await this.executor.rawQuery(INSERT_AUDIT_JOB_SQL, [
      input.id,
      input.workspaceId,
      input.scanExecutionId,
      JSON.stringify(input.payload),
      input.maxAttempts,
      input.availableAt,
      now,
      now,
    ])
    return { jobId: input.id }
  }

  async cancelByScanExecutionId(scanExecutionId: string, now: Date = new Date()): Promise<void> {
    await this.executor.transaction(async (tx) => {
      await tx.rawQuery(
        `UPDATE audit_jobs
         SET status = 'cancelled', locked_at = NULL, locked_by = NULL, updated_at = ?
         WHERE scan_execution_id = ? AND status IN ('queued', 'running')`,
        [now, scanExecutionId]
      )
      await tx.rawQuery(
        `UPDATE scan_executions
         SET status = 'cancelled', completed_at = COALESCE(completed_at, ?)
         WHERE id = ? AND status IN ('queued', 'running')`,
        [now, scanExecutionId]
      )
    })
  }

  async claimNextJob(
    workerId: string,
    options: ResolvedClaimOptions
  ): Promise<ClaimedAuditJob | null> {
    return this.executor.transaction(async (tx) => {
      await tx.rawQuery(CLAIM_COORDINATOR_ADVISORY_LOCK_SQL)

      const countRes = await tx.rawQuery<{ active_count: number }>(COUNT_GLOBAL_RUNNING_SQL)
      const activeCount = Number(countRes.rows[0]?.active_count ?? 0)
      if (activeCount >= options.maxGlobalConcurrency) {
        return null
      }

      const candidateRes = await tx.rawQuery<ClaimRow>(CLAIM_NEXT_JOB_SKIP_LOCKED_SQL, [
        options.maxWorkspaceConcurrency,
      ])
      const candidate = candidateRes.rows[0]
      if (!candidate) {
        return null
      }

      const lockedRes = await tx.rawQuery<ClaimRow>(LOCK_CLAIMED_JOB_SQL, [
        options.now,
        workerId,
        options.now,
        candidate.id,
      ])
      const locked = lockedRes.rows[0]
      if (!locked) {
        return null
      }

      await tx.rawQuery(MARK_EXECUTION_RUNNING_SQL, [options.now, locked.scan_execution_id])
      return {
        id: locked.id,
        workspaceId: locked.workspace_id,
        scanExecutionId: locked.scan_execution_id,
        payload: parsePayload(locked.payload),
        attempts: Number(locked.attempts),
        maxAttempts: Number(locked.max_attempts),
        lockedAt: locked.locked_at ? new Date(locked.locked_at) : options.now,
        lockedBy: locked.locked_by ?? workerId,
      }
    })
  }

  async completeJob(jobId: string, workerId: string, now: Date = new Date()): Promise<boolean> {
    const res = await this.executor.rawQuery(
      `UPDATE audit_jobs
       SET status = 'completed', locked_at = NULL, locked_by = NULL, updated_at = ?
       WHERE id = ? AND status = 'running' AND locked_by = ?`,
      [now, jobId, workerId]
    )
    return (res.rowCount ?? 0) > 0
  }

  async failJob(
    jobId: string,
    workerId: string,
    errorMessage: string,
    options: { retryDelayMs: number; forceTerminal: boolean; now: Date }
  ): Promise<FailJobOutcome> {
    return this.executor.transaction(async (tx) => {
      const currentRes = await tx.rawQuery<{ attempts: number; max_attempts: number }>(
        `SELECT attempts, max_attempts FROM audit_jobs WHERE id = ? AND status = 'running' AND locked_by = ? FOR UPDATE`,
        [jobId, workerId]
      )
      const current = currentRes.rows[0]
      if (!current) {
        return 'not_found'
      }

      const canRetry =
        !options.forceTerminal && Number(current.attempts) < Number(current.max_attempts)
      const nextStatus = canRetry ? 'queued' : 'failed_recoverable'
      const nextAvailableAt = new Date(options.now.getTime() + options.retryDelayMs)

      await tx.rawQuery(
        `UPDATE audit_jobs
         SET status = ?, locked_at = NULL, locked_by = NULL, available_at = ?, last_error = ?, updated_at = ?
         WHERE id = ? AND locked_by = ?`,
        [nextStatus, nextAvailableAt, errorMessage, options.now, jobId, workerId]
      )
      return canRetry ? 'requeued' : 'failed_recoverable'
    })
  }
}
