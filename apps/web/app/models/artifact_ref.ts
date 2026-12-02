import { randomUUID } from 'node:crypto'
import { DateTime } from 'luxon'
import { BaseModel, beforeCreate, belongsTo, column } from '@adonisjs/lucid/orm'
import type { BelongsTo } from '@adonisjs/lucid/types/relations'
import ScanExecution from '#models/scan_execution'
import Workspace from '#models/workspace'

export default class ArtifactRef extends BaseModel {
  @column({ isPrimary: true })
  declare id: string

  @column()
  declare workspaceId: string

  @column()
  declare scanExecutionId: string

  @column()
  declare kind: string

  @column()
  declare storageKey: string

  @column()
  declare contentType: string

  @column()
  declare byteSize: number

  @column()
  declare sha256: string

  @column.dateTime({ autoCreate: true })
  declare createdAt: DateTime

  @belongsTo(() => Workspace, { foreignKey: 'workspaceId' })
  declare workspace: BelongsTo<typeof Workspace>

  @belongsTo(() => ScanExecution, { foreignKey: 'scanExecutionId' })
  declare scanExecution: BelongsTo<typeof ScanExecution>

  @beforeCreate()
  static assignUuid(artifact: ArtifactRef) {
    if (!artifact.id) {
      artifact.id = randomUUID()
    }
  }
}
