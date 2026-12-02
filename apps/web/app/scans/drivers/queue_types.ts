import type { AuditJobPayload } from '@gotchaslop/audit-engine'

export type AuditJobStatus = 'queued' | 'running' | 'completed' | 'failed_recoverable' | 'cancelled'

export interface AuditJobRecord {
  id: string
  workspaceId: string
  scanExecutionId: string
  status: AuditJobStatus
  payload: AuditJobPayload
  attempts: number
  maxAttempts: number
  lockedAt: Date | null
  lockedBy: string | null
  availableAt: Date
  lastError: string | null
  createdAt: Date
  updatedAt: Date | null
}

export interface ClaimedAuditJob {
  id: string
  workspaceId: string
  scanExecutionId: string
  payload: AuditJobPayload
  attempts: number
  maxAttempts: number
  lockedAt: Date
  lockedBy: string
}

export interface InsertAuditJobInput {
  id: string
  workspaceId: string
  scanExecutionId: string
  payload: AuditJobPayload
  maxAttempts: number
  availableAt: Date
}

export interface ClaimJobOptions {
  maxGlobalConcurrency?: number
  maxWorkspaceConcurrency?: number
  now?: Date
}

export interface ResolvedClaimOptions {
  maxGlobalConcurrency: number
  maxWorkspaceConcurrency: number
  now: Date
}

export interface FailJobOptions {
  retryDelayMs?: number
  forceTerminal?: boolean
  now?: Date
}

export type FailJobOutcome = 'requeued' | 'failed_recoverable' | 'not_found'

export interface AuditJobQueueStore {
  insertJob(input: InsertAuditJobInput): Promise<{ jobId: string }>
  cancelByScanExecutionId(scanExecutionId: string, now?: Date): Promise<void>
  claimNextJob(workerId: string, options: ResolvedClaimOptions): Promise<ClaimedAuditJob | null>
  completeJob(jobId: string, workerId: string, now?: Date): Promise<boolean>
  failJob(
    jobId: string,
    workerId: string,
    errorMessage: string,
    options: { retryDelayMs: number; forceTerminal: boolean; now: Date }
  ): Promise<FailJobOutcome>
}

export type SqlBinding = string | number | boolean | Date | null

export interface SqlQueryResult<Row = Record<string, unknown>> {
  rows: Row[]
  rowCount?: number
}

export interface SqlQueryClient {
  rawQuery<Row = Record<string, unknown>>(
    sql: string,
    bindings?: readonly SqlBinding[]
  ): Promise<SqlQueryResult<Row>>
}

export interface SqlTransactionExecutor {
  transaction<T>(callback: (client: SqlQueryClient) => Promise<T>): Promise<T>
  rawQuery<Row = Record<string, unknown>>(
    sql: string,
    bindings?: readonly SqlBinding[]
  ): Promise<SqlQueryResult<Row>>
}
