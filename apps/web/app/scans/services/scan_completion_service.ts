import {
  AdonisScanCompletedMailer,
  type ScanCompletedMailer,
} from '../../mailers/scan_completed_mailer.js'
import { createLucidSqlExecutor } from '../drivers/lucid_audit_job_store.js'
import type { SqlTransactionExecutor } from '../drivers/queue_types.js'

export type TerminalScanStatus =
  | 'completed'
  | 'incomplete_blocked_by_control'
  | 'failed'
  | 'failed_recoverable'
  | 'failed_terminal'

export interface ScanCompletionTransitionInput {
  scanExecutionId: string
  targetStatus: TerminalScanStatus
  countsByClassification: Record<string, number>
  countsBySeverity: Record<string, number>
  summaryExtra?: Record<string, unknown>
  completedAt?: Date
}

export interface ScanCompletionRecord {
  id: string
  workspaceId: string
  targetId: string
  targetLabel: string
  jurisdiction: string
  recipientEmail: string
  recipientName: string | null
  status: string
}

export interface TransitionScanResult {
  transitioned: boolean
  reason: 'transitioned' | 'not_found' | 'already_terminal'
  record: ScanCompletionRecord | null
}

export interface ScanCompletionRepository {
  transitionToTerminal(input: ScanCompletionTransitionInput): Promise<TransitionScanResult>
}

export interface CompleteScanOutcome {
  transitioned: boolean
  reason: 'transitioned' | 'not_found' | 'already_terminal'
  emailDispatched: boolean
  status: string | null
}

export interface ScanCompletionServiceOptions {
  appBaseUrl?: string
  redactionServerKey?: string
}

interface ScanCompletionRow {
  id: string
  workspace_id: string
  target_id: string
  target_url: string
  demo_slug: string | null
  jurisdiction: string
  status: string
  owner_email: string
  owner_full_name: string | null
}

function isActiveStatus(status: string): boolean {
  return status === 'queued' || status === 'running'
}

/**
 * PostgreSQL repository performing atomic `FOR UPDATE` transition on `scan_executions`.
 */
export class LucidScanCompletionRepository implements ScanCompletionRepository {
  constructor(private readonly executor: SqlTransactionExecutor = createLucidSqlExecutor()) {}

  async transitionToTerminal(input: ScanCompletionTransitionInput): Promise<TransitionScanResult> {
    const completedAt = input.completedAt ?? new Date()
    return this.executor.transaction(async (tx) => {
      const res = await tx.rawQuery<ScanCompletionRow>(
        `SELECT se.id,
                se.workspace_id,
                se.target_id,
                t.url AS target_url,
                t.demo_slug,
                se.jurisdiction,
                se.status,
                u.email AS owner_email,
                u.full_name AS owner_full_name
         FROM scan_executions se
         INNER JOIN targets t ON t.id = se.target_id
         INNER JOIN workspaces w ON w.id = se.workspace_id
         INNER JOIN users u ON u.id = w.owner_user_id
         WHERE se.id = ?
         FOR UPDATE OF se`,
        [input.scanExecutionId]
      )

      const row = res.rows[0]
      if (!row) {
        return { transitioned: false, reason: 'not_found', record: null }
      }

      const record: ScanCompletionRecord = {
        id: row.id,
        workspaceId: row.workspace_id,
        targetId: row.target_id,
        targetLabel: row.demo_slug ?? row.target_url,
        jurisdiction: row.jurisdiction,
        recipientEmail: row.owner_email,
        recipientName: row.owner_full_name,
        status: row.status,
      }

      if (!isActiveStatus(row.status)) {
        return { transitioned: false, reason: 'already_terminal', record }
      }

      const summary = {
        countsByClassification: input.countsByClassification,
        countsBySeverity: input.countsBySeverity,
        ...(input.summaryExtra ?? {}),
      }

      await tx.rawQuery(
        `UPDATE scan_executions
         SET status = ?, completed_at = ?, summary = ?::jsonb
         WHERE id = ? AND status IN ('queued', 'running')`,
        [input.targetStatus, completedAt, JSON.stringify(summary), input.scanExecutionId]
      )

      return {
        transitioned: true,
        reason: 'transitioned',
        record: { ...record, status: input.targetStatus },
      }
    })
  }
}

export interface InMemoryScanExecutionEntry extends ScanCompletionRecord {
  completedAt: Date | null
  summary: Record<string, unknown> | null
}

/**
 * In-memory atomic ScanCompletionRepository with per-execution serialization so
 * concurrent completion calls in K07 tests dispatch at most one notification.
 */
export class InMemoryScanCompletionRepository implements ScanCompletionRepository {
  readonly executions = new Map<string, InMemoryScanExecutionEntry>()
  private readonly locks = new Map<string, Promise<void>>()

  private async withLock<T>(scanExecutionId: string, fn: () => Promise<T> | T): Promise<T> {
    const previous = this.locks.get(scanExecutionId) ?? Promise.resolve()
    let release!: () => void
    const current = new Promise<void>((resolve) => {
      release = resolve
    })
    this.locks.set(scanExecutionId, current)
    await previous
    try {
      return await fn()
    } finally {
      release()
      if (this.locks.get(scanExecutionId) === current) {
        this.locks.delete(scanExecutionId)
      }
    }
  }

  async transitionToTerminal(input: ScanCompletionTransitionInput): Promise<TransitionScanResult> {
    return this.withLock(input.scanExecutionId, () => {
      const entry = this.executions.get(input.scanExecutionId)
      if (!entry) {
        return { transitioned: false, reason: 'not_found', record: null }
      }

      if (!isActiveStatus(entry.status)) {
        return {
          transitioned: false,
          reason: 'already_terminal',
          record: { ...entry },
        }
      }

      entry.status = input.targetStatus
      entry.completedAt = input.completedAt ?? new Date()
      entry.summary = {
        countsByClassification: input.countsByClassification,
        countsBySeverity: input.countsBySeverity,
        ...(input.summaryExtra ?? {}),
      }

      return {
        transitioned: true,
        reason: 'transitioned',
        record: { ...entry },
      }
    })
  }
}

/**
 * Contract C10: Performs idempotent state transition inside a DB lock/transaction
 * and dispatches at most one secret-free completion email per `scanExecutionId`.
 */
export class ScanCompletionService {
  private readonly appBaseUrl: string
  private readonly redactionServerKey?: string

  constructor(
    private readonly repository: ScanCompletionRepository = new LucidScanCompletionRepository(),
    private readonly mailer: ScanCompletedMailer = new AdonisScanCompletedMailer(),
    options: ScanCompletionServiceOptions = {}
  ) {
    this.appBaseUrl = (
      options.appBaseUrl ??
      process.env.APP_URL ??
      'http://localhost:3333'
    ).replace(/\/+$/, '')
    this.redactionServerKey = options.redactionServerKey
  }

  async completeScan(input: ScanCompletionTransitionInput): Promise<CompleteScanOutcome> {
    const transition = await this.repository.transitionToTerminal(input)
    if (!transition.transitioned || !transition.record) {
      return {
        transitioned: false,
        reason: transition.reason,
        emailDispatched: false,
        status: transition.record?.status ?? null,
      }
    }

    const dossierUrl = `${this.appBaseUrl}/audits/scans/${transition.record.id}`
    await this.mailer.sendScanCompleted({
      recipientEmail: transition.record.recipientEmail,
      recipientName: transition.record.recipientName,
      scanExecutionId: transition.record.id,
      targetId: transition.record.targetId,
      targetLabel: transition.record.targetLabel,
      status: transition.record.status,
      jurisdiction: transition.record.jurisdiction,
      dossierUrl,
      countsByClassification: input.countsByClassification,
      countsBySeverity: input.countsBySeverity,
      redactionServerKey: this.redactionServerKey,
    })

    return {
      transitioned: true,
      reason: 'transitioned',
      emailDispatched: true,
      status: transition.record.status,
    }
  }
}
