import type { AuditJobRecord, SqlTransactionExecutor } from '../drivers/queue_types.js'
import { createLucidSqlExecutor } from '../drivers/lucid_audit_job_store.js'

export interface ReapedAuditJobInfo {
  jobId: string
  scanExecutionId: string
  workspaceId: string
  outcome: 'requeued' | 'failed_recoverable'
}

export interface ReapStaleLocksResult {
  requeuedJobIds: string[]
  failedJobIds: string[]
  exhaustedScanExecutionIds: string[]
  reapedJobs: ReapedAuditJobInfo[]
}

export interface StaleLockReaperRepository {
  reapExpiredLocks(cutoff: Date, now: Date): Promise<ReapStaleLocksResult>
}

export interface StaleLockReaperOptions {
  staleLockTimeoutMs?: number
}

const DEFAULT_STALE_LOCK_TIMEOUT_MS = 5 * 60 * 1000
const RECLAIMED_ERROR = 'reclaimed_stale_lock'

function createEmptyReapResult(): ReapStaleLocksResult {
  return {
    requeuedJobIds: [],
    failedJobIds: [],
    exhaustedScanExecutionIds: [],
    reapedJobs: [],
  }
}

function recordReapedJob(result: ReapStaleLocksResult, info: ReapedAuditJobInfo): void {
  result.reapedJobs.push(info)
  if (info.outcome === 'requeued') {
    result.requeuedJobIds.push(info.jobId)
    return
  }
  result.failedJobIds.push(info.jobId)
  if (!result.exhaustedScanExecutionIds.includes(info.scanExecutionId)) {
    result.exhaustedScanExecutionIds.push(info.scanExecutionId)
  }
}

/**
 * PostgreSQL repository for StaleLockReaper using row-level SKIP LOCKED locks.
 */
export class LucidStaleLockReaperRepository implements StaleLockReaperRepository {
  constructor(private readonly executor: SqlTransactionExecutor = createLucidSqlExecutor()) {}

  async reapExpiredLocks(cutoff: Date, now: Date): Promise<ReapStaleLocksResult> {
    return this.executor.transaction(async (tx) => {
      const staleRes = await tx.rawQuery<{
        id: string
        workspace_id: string
        scan_execution_id: string
        attempts: number
        max_attempts: number
      }>(
        `SELECT id, workspace_id, scan_execution_id, attempts, max_attempts
         FROM audit_jobs
         WHERE status = 'running'
           AND locked_at IS NOT NULL
           AND locked_at < ?
         FOR UPDATE SKIP LOCKED`,
        [cutoff]
      )

      const result = createEmptyReapResult()

      for (const row of staleRes.rows) {
        const canRetry = Number(row.attempts) < Number(row.max_attempts)
        if (canRetry) {
          await tx.rawQuery(
            `UPDATE audit_jobs
             SET status = 'queued',
                 locked_at = NULL,
                 locked_by = NULL,
                 available_at = ?,
                 last_error = ?,
                 updated_at = ?
             WHERE id = ?`,
            [now, RECLAIMED_ERROR, now, row.id]
          )
          recordReapedJob(result, {
            jobId: row.id,
            scanExecutionId: row.scan_execution_id,
            workspaceId: row.workspace_id,
            outcome: 'requeued',
          })
        } else {
          await tx.rawQuery(
            `UPDATE audit_jobs
             SET status = 'failed_recoverable',
                 locked_at = NULL,
                 locked_by = NULL,
                 last_error = ?,
                 updated_at = ?
             WHERE id = ?`,
            [RECLAIMED_ERROR, now, row.id]
          )
          recordReapedJob(result, {
            jobId: row.id,
            scanExecutionId: row.scan_execution_id,
            workspaceId: row.workspace_id,
            outcome: 'failed_recoverable',
          })
        }
      }

      return result
    })
  }
}

/**
 * In-memory StaleLockReaperRepository backed by a shared job map for K07 unit tests.
 */
export class InMemoryStaleLockReaperRepository implements StaleLockReaperRepository {
  constructor(private readonly jobs: Map<string, AuditJobRecord>) {}

  async reapExpiredLocks(cutoff: Date, now: Date): Promise<ReapStaleLocksResult> {
    const result = createEmptyReapResult()

    for (const job of this.jobs.values()) {
      if (job.status !== 'running' || !job.lockedAt) {
        continue
      }
      if (job.lockedAt.getTime() >= cutoff.getTime()) {
        continue
      }

      if (job.attempts < job.maxAttempts) {
        job.status = 'queued'
        job.lockedAt = null
        job.lockedBy = null
        job.availableAt = new Date(now)
        job.lastError = RECLAIMED_ERROR
        job.updatedAt = new Date(now)
        recordReapedJob(result, {
          jobId: job.id,
          scanExecutionId: job.scanExecutionId,
          workspaceId: job.workspaceId,
          outcome: 'requeued',
        })
      } else {
        job.status = 'failed_recoverable'
        job.lockedAt = null
        job.lockedBy = null
        job.lastError = RECLAIMED_ERROR
        job.updatedAt = new Date(now)
        recordReapedJob(result, {
          jobId: job.id,
          scanExecutionId: job.scanExecutionId,
          workspaceId: job.workspaceId,
          outcome: 'failed_recoverable',
        })
      }
    }

    return result
  }
}

/**
 * Contract C10: Reclaims crashed/stale worker locks older than `staleLockTimeoutMs`.
 */
export class StaleLockReaper {
  private readonly staleLockTimeoutMs: number

  constructor(
    private readonly repository: StaleLockReaperRepository = new LucidStaleLockReaperRepository(),
    options: StaleLockReaperOptions = {}
  ) {
    this.staleLockTimeoutMs = options.staleLockTimeoutMs ?? DEFAULT_STALE_LOCK_TIMEOUT_MS
  }

  async reapStaleLocks(now: Date = new Date()): Promise<ReapStaleLocksResult> {
    const cutoff = new Date(now.getTime() - this.staleLockTimeoutMs)
    return this.repository.reapExpiredLocks(cutoff, now)
  }
}
