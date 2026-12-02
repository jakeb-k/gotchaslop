import { randomUUID } from 'node:crypto'
import { DateTime } from 'luxon'
import { BaseModel, beforeCreate, belongsTo, column } from '@adonisjs/lucid/orm'
import type { BelongsTo } from '@adonisjs/lucid/types/relations'
import ScanExecution from '#models/scan_execution'
import Workspace from '#models/workspace'

export default class Finding extends BaseModel {
  @column({ isPrimary: true })
  declare id: string

  @column()
  declare workspaceId: string

  @column()
  declare scanExecutionId: string

  @column()
  declare ruleId: string

  @column()
  declare ruleVersion: string

  @column()
  declare classification: string

  @column()
  declare severity: string

  @column()
  declare title: string

  @column()
  declare summary: string

  @column({
    prepare: (value: Record<string, unknown>) => JSON.stringify(value),
  })
  declare redactedEvidence: Record<string, unknown>

  @column()
  declare secretFingerprintHmac: string | null

  @column.dateTime({ autoCreate: true })
  declare createdAt: DateTime

  @belongsTo(() => Workspace, { foreignKey: 'workspaceId' })
  declare workspace: BelongsTo<typeof Workspace>

  @belongsTo(() => ScanExecution, { foreignKey: 'scanExecutionId' })
  declare scanExecution: BelongsTo<typeof ScanExecution>

  @beforeCreate()
  static assignUuid(finding: Finding) {
    if (!finding.id) {
      finding.id = randomUUID()
    }
  }
}
