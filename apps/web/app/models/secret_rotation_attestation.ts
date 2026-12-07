import { randomUUID } from 'node:crypto'
import { DateTime } from 'luxon'
import { BaseModel, beforeCreate, belongsTo, column } from '@adonisjs/lucid/orm'
import type { BelongsTo } from '@adonisjs/lucid/types/relations'
import Target from '#models/target'
import User from '#models/user'
import Workspace from '#models/workspace'

export default class SecretRotationAttestation extends BaseModel {
  @column({ isPrimary: true })
  declare id: string

  @column()
  declare workspaceId: string

  @column()
  declare targetId: string

  @column()
  declare secretFingerprintHmac: string

  @column()
  declare providerNote: string | null

  @column()
  declare attestedByUserId: number | null

  @column.dateTime()
  declare attestedAt: DateTime

  @column.dateTime({ autoCreate: true })
  declare createdAt: DateTime

  @belongsTo(() => Workspace, { foreignKey: 'workspaceId' })
  declare workspace: BelongsTo<typeof Workspace>

  @belongsTo(() => Target, { foreignKey: 'targetId' })
  declare target: BelongsTo<typeof Target>

  @belongsTo(() => User, { foreignKey: 'attestedByUserId' })
  declare attestedByUser: BelongsTo<typeof User>

  @beforeCreate()
  static assignUuid(record: SecretRotationAttestation) {
    if (!record.id) {
      record.id = randomUUID()
    }
  }
}
