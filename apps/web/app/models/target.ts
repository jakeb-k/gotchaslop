import { randomUUID } from 'node:crypto'
import { DateTime } from 'luxon'
import { BaseModel, beforeCreate, belongsTo, column } from '@adonisjs/lucid/orm'
import type { BelongsTo } from '@adonisjs/lucid/types/relations'
import Workspace from '#models/workspace'

export type TargetKind = 'synthetic_showcase' | 'external_url'
export type TargetVerificationStatus = 'pre_authorized' | 'unverified' | 'verified' | 'revoked'

export default class Target extends BaseModel {
  @column({ isPrimary: true })
  declare id: string

  @column()
  declare workspaceId: string

  @column()
  declare url: string

  @column()
  declare kind: TargetKind

  @column()
  declare verificationStatus: TargetVerificationStatus

  @column()
  declare demoSlug: string | null

  @column.dateTime({ autoCreate: true })
  declare createdAt: DateTime

  @column.dateTime({ autoCreate: true, autoUpdate: true })
  declare updatedAt: DateTime | null

  @belongsTo(() => Workspace, { foreignKey: 'workspaceId' })
  declare workspace: BelongsTo<typeof Workspace>

  @beforeCreate()
  static assignUuid(target: Target) {
    if (!target.id) {
      target.id = randomUUID()
    }
  }
}
