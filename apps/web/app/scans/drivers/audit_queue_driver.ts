import type { AuditJobPayload } from '@gotchaslop/audit-engine'

/**
 * Contract C03: Plug-and-play queue boundary decoupling apps/web HTTP dispatch
 * from background worker execution (DatabaseQueueDriver in G0-G4, swappable
 * to RedisBullMqDriver or LambdaSqsDriver in G5).
 */
export interface AuditQueueDriver {
  enqueue(job: AuditJobPayload): Promise<{ jobId: string }>
  cancel(scanExecutionId: string): Promise<void>
}
