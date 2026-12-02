import type { DatabaseQueueDriver } from '../drivers/database_queue_driver.js'
import type { ClaimedAuditJob } from '../drivers/queue_types.js'
import { createArtifactStoreFromEnv, type ArtifactStore } from '../storage/artifact_store.js'
import {
  buildDefaultAuditProcessor,
  type AuditJobProcessor,
  type AuditJobProcessorResult,
} from './default_audit_processor.js'
import { FindingPersistenceService } from './finding_persistence_service.js'
import {
  ScanCompletionService,
  type ScanCompletionTransitionInput,
} from './scan_completion_service.js'
import type { ReapStaleLocksResult, StaleLockReaper } from './stale_lock_reaper.js'

export type { AuditJobProcessor, AuditJobProcessorResult }

export interface AuditWorkerLoopOptions {
  workerId: string
  concurrency?: number
  pollIntervalMs?: number
  maxWorkspaceConcurrency?: number
  artifactStore?: ArtifactStore
  findingPersistence?: FindingPersistenceService
  completionService?: ScanCompletionService
  processor?: AuditJobProcessor
  logger?: {
    info(message: string): void
    error(message: string): void
  }
}

export interface WorkerCycleResult {
  reaped: ReapStaleLocksResult
  claimedCount: number
  completedCount: number
  failedCount: number
}

/**
 * Contract C10: Worker execution loop coordinating stale-lock reaping, bounded
 * concurrency claiming via DatabaseQueueDriver, and graceful shutdown.
 */
export class AuditWorkerLoop {
  private readonly concurrency: number
  private readonly pollIntervalMs: number
  private readonly maxWorkspaceConcurrency: number
  private readonly completionService: ScanCompletionService
  private readonly processor: AuditJobProcessor
  private readonly inFlight = new Set<Promise<void>>()
  private activeCyclePromise: Promise<void> | null = null
  private sleepTimer: ReturnType<typeof setTimeout> | null = null
  private sleepResolve: (() => void) | null = null
  private stopping = false

  constructor(
    private readonly queueDriver: DatabaseQueueDriver,
    private readonly reaper: StaleLockReaper,
    private readonly options: AuditWorkerLoopOptions
  ) {
    this.concurrency = Math.max(1, options.concurrency ?? 2)
    this.pollIntervalMs = Math.max(50, options.pollIntervalMs ?? 1500)
    this.maxWorkspaceConcurrency = Math.max(1, options.maxWorkspaceConcurrency ?? 2)
    this.completionService = options.completionService ?? new ScanCompletionService()

    const artifactStore = options.artifactStore ?? createArtifactStoreFromEnv()
    const findingPersistence = options.findingPersistence ?? new FindingPersistenceService()
    this.processor =
      options.processor ?? buildDefaultAuditProcessor(artifactStore, findingPersistence)
  }

  get activeJobCount(): number {
    return this.inFlight.size
  }

  async runOnce(): Promise<WorkerCycleResult> {
    const reaped = await this.reapAndNotify()
    let claimedCount = 0
    let completedCount = 0
    let failedCount = 0

    const availableSlots = Math.max(0, this.concurrency - this.inFlight.size)
    const claimedJobs: ClaimedAuditJob[] = []
    for (let i = 0; i < availableSlots; i += 1) {
      const job = await this.claimNextForWorker()
      if (!job) {
        break
      }
      claimedJobs.push(job)
      claimedCount += 1
    }

    await Promise.all(
      claimedJobs.map(async (job) => {
        const ok = await this.trackExecution(job)
        if (ok) {
          completedCount += 1
        } else {
          failedCount += 1
        }
      })
    )

    return { reaped, claimedCount, completedCount, failedCount }
  }

  async start(): Promise<void> {
    this.stopping = false
    while (!this.stopping) {
      const cycle = this.runCycleNonBlocking().catch((error: unknown) => {
        const message = error instanceof Error ? error.message : String(error)
        this.options.logger?.error(`Worker cycle error: ${message}`)
      })
      this.activeCyclePromise = cycle
      try {
        await cycle
      } finally {
        if (this.activeCyclePromise === cycle) {
          this.activeCyclePromise = null
        }
      }
      if (this.stopping) {
        break
      }
      await this.sleepForPollInterval()
    }
    await this.waitForIdle()
  }

  async stop(): Promise<void> {
    this.stopping = true
    if (this.sleepTimer) {
      clearTimeout(this.sleepTimer)
      this.sleepTimer = null
    }
    if (this.sleepResolve) {
      const resolve = this.sleepResolve
      this.sleepResolve = null
      resolve()
    }
    await this.waitForIdle()
  }

  async waitForIdle(): Promise<void> {
    while (this.activeCyclePromise !== null || this.inFlight.size > 0) {
      if (this.activeCyclePromise) {
        await this.activeCyclePromise.catch(() => undefined)
      }
      if (this.inFlight.size > 0) {
        await Promise.allSettled([...this.inFlight])
      }
    }
  }

  private sleepForPollInterval(): Promise<void> {
    if (this.stopping) {
      return Promise.resolve()
    }
    return new Promise((resolve) => {
      this.sleepResolve = resolve
      this.sleepTimer = setTimeout(() => {
        this.sleepTimer = null
        this.sleepResolve = null
        resolve()
      }, this.pollIntervalMs)
    })
  }

  private async runCycleNonBlocking(): Promise<void> {
    await this.reapAndNotify()
    while (!this.stopping && this.inFlight.size < this.concurrency) {
      const job = await this.claimNextForWorker()
      if (!job) {
        break
      }
      void this.trackExecution(job)
    }
  }

  private async claimNextForWorker(): Promise<ClaimedAuditJob | null> {
    const job = await this.queueDriver.claimNextJob(this.options.workerId, {
      maxGlobalConcurrency: this.concurrency,
      maxWorkspaceConcurrency: this.maxWorkspaceConcurrency,
    })
    if (job) {
      this.logEvent('info', 'audit_job_claimed', {
        jobId: job.id,
        scanExecutionId: job.scanExecutionId,
        workspaceId: job.workspaceId,
        workerId: this.options.workerId,
        attempts: job.attempts,
      })
    }
    return job
  }

  private async reapAndNotify(): Promise<ReapStaleLocksResult> {
    const reaped = await this.reaper.reapStaleLocks()
    for (const entry of reaped.reapedJobs) {
      const level = entry.outcome === 'failed_recoverable' ? 'error' : 'info'
      this.logEvent(level, 'stale_lock_reaped', {
        jobId: entry.jobId,
        scanExecutionId: entry.scanExecutionId,
        workspaceId: entry.workspaceId,
        outcome: entry.outcome,
      })
    }

    for (const scanExecutionId of reaped.exhaustedScanExecutionIds) {
      const match = reaped.reapedJobs.find((item) => item.scanExecutionId === scanExecutionId)
      await this.completeScanSafely(
        'stale_lock_completion_failed',
        { jobId: match?.jobId ?? null, scanExecutionId, workspaceId: match?.workspaceId ?? null },
        {
          scanExecutionId,
          targetStatus: 'failed_recoverable',
          countsByClassification: {},
          countsBySeverity: {},
          summaryExtra: { failureReason: 'reclaimed_stale_lock_exhausted' },
        }
      )
    }
    return reaped
  }

  private async completeScanSafely(
    errorEvent: string,
    logContext: Record<string, unknown>,
    input: ScanCompletionTransitionInput
  ): Promise<void> {
    try {
      await this.completionService.completeScan(input)
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      this.logEvent('error', errorEvent, { ...logContext, error: message })
    }
  }

  private async handleExecutionFailure(job: ClaimedAuditJob, error: unknown): Promise<void> {
    const message = error instanceof Error ? error.message : 'worker_execution_failed'
    try {
      const failOutcome = await this.queueDriver.failJob(job.id, this.options.workerId, message)
      this.logEvent('error', 'audit_job_failed', {
        jobId: job.id,
        scanExecutionId: job.scanExecutionId,
        workspaceId: job.workspaceId,
        failOutcome,
        error: message,
      })
      if (failOutcome === 'failed_recoverable') {
        await this.completionService.completeScan({
          scanExecutionId: job.scanExecutionId,
          targetStatus: 'failed_recoverable',
          countsByClassification: {},
          countsBySeverity: {},
          summaryExtra: { failureReason: 'job_attempts_exhausted' },
        })
      }
    } catch (recoveryError) {
      const recoveryMessage =
        recoveryError instanceof Error ? recoveryError.message : String(recoveryError)
      this.logEvent('error', 'audit_job_recovery_failed', {
        jobId: job.id,
        scanExecutionId: job.scanExecutionId,
        workspaceId: job.workspaceId,
        error: recoveryMessage,
      })
    }
  }

  private async executeTrackedJob(job: ClaimedAuditJob): Promise<boolean> {
    let outcome: AuditJobProcessorResult
    let lockStillOwned: boolean
    try {
      outcome = await this.processor(job)
      lockStillOwned = await this.queueDriver.completeJob(job.id, this.options.workerId)
    } catch (error) {
      await this.handleExecutionFailure(job, error)
      return false
    }

    if (!lockStillOwned) {
      this.logEvent('error', 'audit_job_lock_lost', {
        jobId: job.id,
        scanExecutionId: job.scanExecutionId,
        workspaceId: job.workspaceId,
        workerId: this.options.workerId,
      })
      return false
    }

    this.logEvent('info', 'audit_job_completed', {
      jobId: job.id,
      scanExecutionId: job.scanExecutionId,
      workspaceId: job.workspaceId,
      targetStatus: outcome.targetStatus,
    })
    await this.completeScanSafely(
      'scan_completion_notification_failed',
      { jobId: job.id, scanExecutionId: job.scanExecutionId, workspaceId: job.workspaceId },
      {
        scanExecutionId: job.scanExecutionId,
        targetStatus: outcome.targetStatus,
        countsByClassification: outcome.countsByClassification,
        countsBySeverity: outcome.countsBySeverity,
        summaryExtra: outcome.summaryExtra,
      }
    )
    return true
  }

  private trackExecution(job: ClaimedAuditJob): Promise<boolean> {
    let succeeded = false
    const task = this.executeTrackedJob(job).then((ok) => {
      succeeded = ok
    })

    const wrapped = task.finally(() => {
      this.inFlight.delete(wrapped)
    })
    this.inFlight.add(wrapped)
    return wrapped.then(() => succeeded)
  }

  private logEvent(level: 'info' | 'error', event: string, fields: Record<string, unknown>): void {
    this.options.logger?.[level](JSON.stringify({ event, ...fields }))
  }
}
