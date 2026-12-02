import { randomUUID } from 'node:crypto'
import { DateTime } from 'luxon'
import { BaseModel, beforeCreate, belongsTo, column } from '@adonisjs/lucid/orm'
import type { BelongsTo } from '@adonisjs/lucid/types/relations'
import Workspace from '#models/workspace'

export type DeletionResourceType = 'scan_execution' | 'target'
export type DeletionEventStatus = 'pending' | 'retry_pending' | 'completed'

export default class DeletionEvent extends BaseModel {
  @column({ isPrimary: true })
  declare id: string

  @column()
  declare workspaceId: string | null

  @column()
  declare resourceType: DeletionResourceType

  @column()
  declare resourceId: string

  @column()
  declare status: DeletionEventStatus

  @column.dateTime()
  declare backupExpiryAt: DateTime | null

  @column.dateTime()
  declare completedAt: DateTime | null

  @column.dateTime({ autoCreate: true })
  declare createdAt: DateTime

  @belongsTo(() => Workspace, { foreignKey: 'workspaceId' })
  declare workspace: BelongsTo<typeof Workspace>

  @beforeCreate()
  static assignUuid(event: DeletionEvent) {
    if (!event.id) {
      event.id = randomUUID()
    }
  }
}
