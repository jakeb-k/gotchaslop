import { randomUUID } from 'node:crypto'
import { DateTime } from 'luxon'
import { BaseModel, beforeCreate, belongsTo, column } from '@adonisjs/lucid/orm'
import type { BelongsTo } from '@adonisjs/lucid/types/relations'
import type { AuditJobPayload } from '@gotchaslop/audit-engine'
import ScanExecution from '#models/scan_execution'
import Workspace from '#models/workspace'

export type AuditJobStatus = 'queued' | 'running' | 'completed' | 'failed_recoverable' | 'cancelled'

export default class AuditJob extends BaseModel {
  @column({ isPrimary: true })
  declare id: string

  @column()
  declare workspaceId: string

  @column()
  declare scanExecutionId: string

  @column()
  declare status: AuditJobStatus

  @column({
    prepare: (value: AuditJobPayload) => JSON.stringify(value),
  })
  declare payload: AuditJobPayload

  @column()
  declare attempts: number

  @column()
  declare maxAttempts: number

  @column.dateTime()
  declare lockedAt: DateTime | null

  @column()
  declare lockedBy: string | null

  @column.dateTime()
  declare availableAt: DateTime

  @column()
  declare lastError: string | null

  @column.dateTime({ autoCreate: true })
  declare createdAt: DateTime

  @column.dateTime({ autoCreate: true, autoUpdate: true })
  declare updatedAt: DateTime | null

  @belongsTo(() => Workspace, { foreignKey: 'workspaceId' })
  declare workspace: BelongsTo<typeof Workspace>

  @belongsTo(() => ScanExecution, { foreignKey: 'scanExecutionId' })
  declare scanExecution: BelongsTo<typeof ScanExecution>

  @beforeCreate()
  static assignUuid(job: AuditJob) {
    if (!job.id) {
      job.id = randomUUID()
    }
  }
}
