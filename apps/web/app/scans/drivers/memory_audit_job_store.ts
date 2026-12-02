import type {
  AuditJobQueueStore,
  AuditJobRecord,
  ClaimedAuditJob,
  FailJobOutcome,
  InsertAuditJobInput,
  ResolvedClaimOptions,
} from './queue_types.js'

/**
 * In-memory atomic queue store for fast unit/concurrency tests without PostgreSQL.
 */
export class InMemoryAuditJobQueueStore implements AuditJobQueueStore {
  readonly jobs = new Map<string, AuditJobRecord>()
  readonly cancelledExecutionIds = new Set<string>()
  private mutex: Promise<void> = Promise.resolve()

  private runSerialized<T>(fn: () => Promise<T> | T): Promise<T> {
    const next = this.mutex.then(() => fn())
    this.mutex = next.then(
      () => undefined,
      () => undefined
    )
    return next
  }

  async insertJob(input: InsertAuditJobInput): Promise<{ jobId: string }> {
    return this.runSerialized(() => {
      const now = new Date()
      this.jobs.set(input.id, {
        id: input.id,
        workspaceId: input.workspaceId,
        scanExecutionId: input.scanExecutionId,
        status: 'queued',
        payload: structuredClone(input.payload),
        attempts: 0,
        maxAttempts: input.maxAttempts,
        lockedAt: null,
        lockedBy: null,
        availableAt: new Date(input.availableAt),
        lastError: null,
        createdAt: now,
        updatedAt: now,
      })
      return { jobId: input.id }
    })
  }

  async cancelByScanExecutionId(scanExecutionId: string, now: Date = new Date()): Promise<void> {
    return this.runSerialized(() => {
      this.cancelledExecutionIds.add(scanExecutionId)
      for (const job of this.jobs.values()) {
        if (
          job.scanExecutionId === scanExecutionId &&
          (job.status === 'queued' || job.status === 'running')
        ) {
          job.status = 'cancelled'
          job.lockedAt = null
          job.lockedBy = null
          job.updatedAt = now
        }
      }
    })
  }

  async claimNextJob(
    workerId: string,
    options: ResolvedClaimOptions
  ): Promise<ClaimedAuditJob | null> {
    return this.runSerialized(() => {
      const runningJobs = [...this.jobs.values()].filter((job) => job.status === 'running')
      if (runningJobs.length >= options.maxGlobalConcurrency) {
        return null
      }

      const workspaceRunningCounts = new Map<string, number>()
      for (const job of runningJobs) {
        workspaceRunningCounts.set(
          job.workspaceId,
          (workspaceRunningCounts.get(job.workspaceId) ?? 0) + 1
        )
      }

      const eligible = [...this.jobs.values()]
        .filter((job) => {
          if (job.status !== 'queued') return false
          if (job.availableAt.getTime() > options.now.getTime()) return false
          const wsRunning = workspaceRunningCounts.get(job.workspaceId) ?? 0
          return wsRunning < options.maxWorkspaceConcurrency
        })
        .sort((a, b) => {
          const availDiff = a.availableAt.getTime() - b.availableAt.getTime()
          return availDiff !== 0 ? availDiff : a.createdAt.getTime() - b.createdAt.getTime()
        })

      const nextJob = eligible[0]
      if (!nextJob) {
        return null
      }

      nextJob.status = 'running'
      nextJob.attempts += 1
      nextJob.lockedAt = new Date(options.now)
      nextJob.lockedBy = workerId
      nextJob.updatedAt = new Date(options.now)

      return {
        id: nextJob.id,
        workspaceId: nextJob.workspaceId,
        scanExecutionId: nextJob.scanExecutionId,
        payload: structuredClone(nextJob.payload),
        attempts: nextJob.attempts,
        maxAttempts: nextJob.maxAttempts,
        lockedAt: nextJob.lockedAt,
        lockedBy: workerId,
      }
    })
  }

  async completeJob(jobId: string, workerId: string, now: Date = new Date()): Promise<boolean> {
    return this.runSerialized(() => {
      const job = this.jobs.get(jobId)
      if (!job || job.status !== 'running' || job.lockedBy !== workerId) {
        return false
      }
      job.status = 'completed'
      job.lockedAt = null
      job.lockedBy = null
      job.updatedAt = now
      return true
    })
  }

  async failJob(
    jobId: string,
    workerId: string,
    errorMessage: string,
    options: { retryDelayMs: number; forceTerminal: boolean; now: Date }
  ): Promise<FailJobOutcome> {
    return this.runSerialized(() => {
      const job = this.jobs.get(jobId)
      if (!job || job.status !== 'running' || job.lockedBy !== workerId) {
        return 'not_found'
      }

      const canRetry = !options.forceTerminal && job.attempts < job.maxAttempts
      job.status = canRetry ? 'queued' : 'failed_recoverable'
      job.lockedAt = null
      job.lockedBy = null
      job.availableAt = new Date(options.now.getTime() + options.retryDelayMs)
      job.lastError = errorMessage
      job.updatedAt = options.now
      return canRetry ? 'requeued' : 'failed_recoverable'
    })
  }
}
