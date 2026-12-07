import { randomUUID } from 'node:crypto'
import type { JurisdictionProfile } from '@gotchaslop/audit-engine'
import type {
  TargetAuthorityDenyReason,
  TargetAuthorityGuard,
} from '../../targets/services/target_authority_guard.js'
import type { AuditQueueDriver } from '../drivers/audit_queue_driver.js'
import { DatabaseQueueDriver } from '../drivers/database_queue_driver.js'

export interface QueuedScanExecutionRecord {
  id: string
  workspaceId: string
  targetId: string
  predecessorExecutionId: string | null
  jurisdiction: JurisdictionProfile
  status: 'queued'
}

export interface ScanDispatchRepository {
  createQueuedExecution(input: {
    workspaceId: string
    targetId: string
    jurisdiction: JurisdictionProfile
  }): Promise<QueuedScanExecutionRecord>
}

export class LucidScanDispatchRepository implements ScanDispatchRepository {
  async createQueuedExecution(input: {
    workspaceId: string
    targetId: string
    jurisdiction: JurisdictionProfile
  }): Promise<QueuedScanExecutionRecord> {
    const { default: ScanExecution } = await import('#models/scan_execution')
    const previous = await ScanExecution.query()
      .where('workspaceId', input.workspaceId)
      .where('targetId', input.targetId)
      .whereIn('status', ['completed', 'incomplete_blocked_by_control'])
      .orderBy('createdAt', 'desc')
      .first()

    const execution = await ScanExecution.create({
      workspaceId: input.workspaceId,
      targetId: input.targetId,
      predecessorExecutionId: previous?.id ?? null,
      jurisdiction: input.jurisdiction,
      status: 'queued',
    })
    return {
      id: execution.id,
      workspaceId: execution.workspaceId,
      targetId: execution.targetId,
      predecessorExecutionId: execution.predecessorExecutionId ?? null,
      jurisdiction: input.jurisdiction,
      status: 'queued',
    }
  }
}

export class InMemoryScanDispatchRepository implements ScanDispatchRepository {
  readonly executions: QueuedScanExecutionRecord[] = []

  async createQueuedExecution(input: {
    workspaceId: string
    targetId: string
    jurisdiction: JurisdictionProfile
  }): Promise<QueuedScanExecutionRecord> {
    const previous = [...this.executions]
      .reverse()
      .find((e) => e.workspaceId === input.workspaceId && e.targetId === input.targetId)
    const record: QueuedScanExecutionRecord = {
      id: randomUUID(),
      workspaceId: input.workspaceId,
      targetId: input.targetId,
      predecessorExecutionId: previous?.id ?? null,
      jurisdiction: input.jurisdiction,
      status: 'queued',
    }
    this.executions.push(record)
    return record
  }
}

export type DispatchScanOutcome =
  | {
      ok: true
      scanExecutionId: string
      jobId: string
      status: 'queued'
    }
  | {
      ok: false
      status: 403 | 404
      error: TargetAuthorityDenyReason
    }

/**
 * Enforces TargetAuthorityGuard, creates a queued `scan_executions` record,
 * and enqueues the audit job onto the configured AuditQueueDriver.
 */
export class ScanDispatchService {
  constructor(
    private readonly authorityGuard: Pick<TargetAuthorityGuard, 'authorize'>,
    private readonly repository: ScanDispatchRepository = new LucidScanDispatchRepository(),
    private readonly queueDriver: Pick<AuditQueueDriver, 'enqueue'> = new DatabaseQueueDriver()
  ) {}

  async dispatchScan(input: {
    workspaceId: string
    targetId: string
    jurisdiction?: JurisdictionProfile
  }): Promise<DispatchScanOutcome> {
    const decision = await this.authorityGuard.authorize({
      actorWorkspaceId: input.workspaceId,
      targetId: input.targetId,
    })

    if (!decision.allowed) {
      return {
        ok: false,
        status: decision.reason === 'target_not_found' ? 404 : 403,
        error: decision.reason,
      }
    }

    const jurisdiction: JurisdictionProfile = input.jurisdiction ?? 'AU'
    const execution = await this.repository.createQueuedExecution({
      workspaceId: input.workspaceId,
      targetId: decision.target.id,
      jurisdiction,
    })

    const { jobId } = await this.queueDriver.enqueue({
      scanExecutionId: execution.id,
      workspaceId: input.workspaceId,
      targetId: decision.target.id,
      targetUrl: decision.target.url,
      jurisdiction,
      predecessorExecutionId: execution.predecessorExecutionId,
      requestedAt: new Date().toISOString(),
    })

    return {
      ok: true,
      scanExecutionId: execution.id,
      jobId,
      status: 'queued',
    }
  }
}
