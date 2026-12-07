import { randomUUID } from 'node:crypto'
import { DateTime } from 'luxon'
import { BaseModel, beforeCreate, belongsTo, column } from '@adonisjs/lucid/orm'
import type { BelongsTo } from '@adonisjs/lucid/types/relations'
import Finding from '#models/finding'
import ScanExecution from '#models/scan_execution'
import Workspace from '#models/workspace'

export default class RemediationPlan extends BaseModel {
  @column({ isPrimary: true })
  declare id: string

  @column()
  declare workspaceId: string

  @column()
  declare scanExecutionId: string

  @column()
  declare findingId: string

  @column()
  declare confidenceLevel: string

  @column()
  declare regressionRiskTier: string

  @column()
  declare status: string

  @column()
  declare prUrl: string | null

  @column()
  declare prNumber: number | null

  @column()
  declare branchName: string | null

  @column()
  declare builderPrompt: string

  @column({
    prepare: (value: unknown) => (value === null ? null : JSON.stringify(value)),
  })
  declare proposedTests: Record<string, unknown> | unknown[] | null

  @column.dateTime({ autoCreate: true })
  declare createdAt: DateTime

  @column.dateTime({ autoCreate: true, autoUpdate: true })
  declare updatedAt: DateTime | null

  @belongsTo(() => Workspace, { foreignKey: 'workspaceId' })
  declare workspace: BelongsTo<typeof Workspace>

  @belongsTo(() => ScanExecution, { foreignKey: 'scanExecutionId' })
  declare scanExecution: BelongsTo<typeof ScanExecution>

  @belongsTo(() => Finding, { foreignKey: 'findingId' })
  declare finding: BelongsTo<typeof Finding>

  @beforeCreate()
  static assignUuid(record: RemediationPlan) {
    if (!record.id) {
      record.id = randomUUID()
    }
  }
}
