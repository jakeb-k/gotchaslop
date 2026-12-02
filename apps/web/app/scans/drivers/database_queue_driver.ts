import { randomUUID } from 'node:crypto'
import type { AuditJobPayload } from '@gotchaslop/audit-engine'
import { Redactor } from '@gotchaslop/audit-engine/redactor'
import type { AuditQueueDriver } from './audit_queue_driver.js'
import { LucidAuditJobQueueStore } from './lucid_audit_job_store.js'
import type {
  AuditJobQueueStore,
  ClaimedAuditJob,
  ClaimJobOptions,
  FailJobOptions,
  FailJobOutcome,
} from './queue_types.js'

export interface DatabaseQueueDriverOptions {
  defaultMaxAttempts?: number
  maxGlobalConcurrency?: number
  maxWorkspaceConcurrency?: number
  retryDelayMs?: number
  redactionServerKey?: string
}

const DEFAULT_MAX_ATTEMPTS = 3
const DEFAULT_GLOBAL_CONCURRENCY = 4
const DEFAULT_WORKSPACE_CONCURRENCY = 2
const DEFAULT_RETRY_DELAY_MS = 1000
const FALLBACK_ERROR_REDACTION_KEY = 'gotchaslop-queue-error-redactor'

function sanitizeErrorMessage(rawError: string, targetId: string, serverKey?: string): string {
  const key =
    serverKey ||
    process.env.REDACTION_HMAC_KEY ||
    process.env.APP_KEY ||
    FALLBACK_ERROR_REDACTION_KEY
  const redactor = new Redactor()
  return redactor.redactString(rawError, { targetId, serverKey: key }).text.slice(0, 500)
}

/**
 * Contract C03: PostgreSQL SKIP LOCKED queue driver implementing AuditQueueDriver
 * plus atomic worker claiming, completion, and retry-aware failure handling.
 */
export class DatabaseQueueDriver implements AuditQueueDriver {
  private readonly defaultMaxAttempts: number
  private readonly maxGlobalConcurrency: number
  private readonly maxWorkspaceConcurrency: number
  private readonly retryDelayMs: number
  private readonly redactionServerKey?: string

  constructor(
    private readonly store: AuditJobQueueStore = new LucidAuditJobQueueStore(),
    options: DatabaseQueueDriverOptions = {}
  ) {
    this.defaultMaxAttempts = options.defaultMaxAttempts ?? DEFAULT_MAX_ATTEMPTS
    this.maxGlobalConcurrency = options.maxGlobalConcurrency ?? DEFAULT_GLOBAL_CONCURRENCY
    this.maxWorkspaceConcurrency = options.maxWorkspaceConcurrency ?? DEFAULT_WORKSPACE_CONCURRENCY
    this.retryDelayMs = options.retryDelayMs ?? DEFAULT_RETRY_DELAY_MS
    this.redactionServerKey = options.redactionServerKey
  }

  async enqueue(job: AuditJobPayload): Promise<{ jobId: string }> {
    const jobId = randomUUID()
    const parsedRequestedAt = Date.parse(job.requestedAt)
    const availableAt = Number.isNaN(parsedRequestedAt) ? new Date() : new Date(parsedRequestedAt)

    return this.store.insertJob({
      id: jobId,
      workspaceId: job.workspaceId,
      scanExecutionId: job.scanExecutionId,
      payload: job,
      maxAttempts: this.defaultMaxAttempts,
      availableAt,
    })
  }

  async cancel(scanExecutionId: string): Promise<void> {
    await this.store.cancelByScanExecutionId(scanExecutionId, new Date())
  }

  async claimNextJob(
    workerId: string,
    options: ClaimJobOptions = {}
  ): Promise<ClaimedAuditJob | null> {
    return this.store.claimNextJob(workerId, {
      maxGlobalConcurrency: options.maxGlobalConcurrency ?? this.maxGlobalConcurrency,
      maxWorkspaceConcurrency: options.maxWorkspaceConcurrency ?? this.maxWorkspaceConcurrency,
      now: options.now ?? new Date(),
    })
  }

  async completeJob(jobId: string, workerId: string): Promise<boolean> {
    return this.store.completeJob(jobId, workerId, new Date())
  }

  async failJob(
    jobId: string,
    workerId: string,
    errorMessage: string,
    options: FailJobOptions = {}
  ): Promise<FailJobOutcome> {
    const safeError = sanitizeErrorMessage(errorMessage, jobId, this.redactionServerKey)
    return this.store.failJob(jobId, workerId, safeError, {
      retryDelayMs: options.retryDelayMs ?? this.retryDelayMs,
      forceTerminal: options.forceTerminal ?? false,
      now: options.now ?? new Date(),
    })
  }
}
