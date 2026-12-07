import { randomUUID } from 'node:crypto'
import { DateTime } from 'luxon'
import { BaseModel, beforeCreate, belongsTo, column } from '@adonisjs/lucid/orm'
import type { BelongsTo } from '@adonisjs/lucid/types/relations'
import Finding from '#models/finding'
import User from '#models/user'
import Workspace from '#models/workspace'

export type FindingDispositionStatus =
  'false_positive' | 'not_applicable' | 'needs_expert_review' | 'withdrawn'

export default class FindingDisposition extends BaseModel {
  @column({ isPrimary: true })
  declare id: string

  @column()
  declare workspaceId: string

  @column()
  declare findingId: string

  @column()
  declare disposition: FindingDispositionStatus

  @column()
  declare note: string | null

  @column()
  declare actorUserId: number | null

  @column.dateTime({ autoCreate: true })
  declare createdAt: DateTime

  @column.dateTime({ autoCreate: true, autoUpdate: true })
  declare updatedAt: DateTime | null

  @belongsTo(() => Workspace, { foreignKey: 'workspaceId' })
  declare workspace: BelongsTo<typeof Workspace>

  @belongsTo(() => Finding, { foreignKey: 'findingId' })
  declare finding: BelongsTo<typeof Finding>

  @belongsTo(() => User, { foreignKey: 'actorUserId' })
  declare actorUser: BelongsTo<typeof User>

  @beforeCreate()
  static assignUuid(record: FindingDisposition) {
    if (!record.id) {
      record.id = randomUUID()
    }
  }
}
