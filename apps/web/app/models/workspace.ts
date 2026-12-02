import { randomUUID } from 'node:crypto'
import { DateTime } from 'luxon'
import { BaseModel, beforeCreate, belongsTo, column } from '@adonisjs/lucid/orm'
import type { BelongsTo } from '@adonisjs/lucid/types/relations'
import User from '#models/user'

export default class Workspace extends BaseModel {
  @column({ isPrimary: true })
  declare id: string

  @column()
  declare ownerUserId: number

  @column()
  declare name: string

  @column()
  declare slug: string

  @column()
  declare externalOnboardingEnabled: boolean

  @column.dateTime({ autoCreate: true })
  declare createdAt: DateTime

  @column.dateTime({ autoCreate: true, autoUpdate: true })
  declare updatedAt: DateTime | null

  @belongsTo(() => User, { foreignKey: 'ownerUserId' })
  declare owner: BelongsTo<typeof User>

  @beforeCreate()
  static assignUuid(workspace: Workspace) {
    if (!workspace.id) {
      workspace.id = randomUUID()
    }
  }
}
