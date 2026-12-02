import { randomUUID } from 'node:crypto'
import { DateTime } from 'luxon'
import { BaseModel, beforeCreate, belongsTo, column } from '@adonisjs/lucid/orm'
import type { BelongsTo } from '@adonisjs/lucid/types/relations'
import Target from '#models/target'
import Workspace from '#models/workspace'

export type ScanExecutionStatus =
  | 'queued'
  | 'running'
  | 'completed'
  | 'incomplete_blocked_by_control'
  | 'cancelled'
  | 'failed'
  | 'failed_recoverable'
  | 'failed_terminal'

export default class ScanExecution extends BaseModel {
  @column({ isPrimary: true })
  declare id: string

  @column()
  declare workspaceId: string

  @column()
  declare targetId: string

  @column()
  declare predecessorExecutionId: string | null

  @column()
  declare jurisdiction: string

  @column()
  declare status: ScanExecutionStatus

  @column.dateTime()
  declare startedAt: DateTime | null

  @column.dateTime()
  declare completedAt: DateTime | null

  @column({
    prepare: (value: Record<string, unknown> | null) =>
      value === null ? null : JSON.stringify(value),
  })
  declare summary: Record<string, unknown> | null

  @column.dateTime({ autoCreate: true })
  declare createdAt: DateTime

  @belongsTo(() => Workspace, { foreignKey: 'workspaceId' })
  declare workspace: BelongsTo<typeof Workspace>

  @belongsTo(() => Target, { foreignKey: 'targetId' })
  declare target: BelongsTo<typeof Target>

  @beforeCreate()
  static assignUuid(execution: ScanExecution) {
    if (!execution.id) {
      execution.id = randomUUID()
    }
  }
}
