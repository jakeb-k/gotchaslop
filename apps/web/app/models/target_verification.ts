import { randomUUID } from 'node:crypto'
import { DateTime } from 'luxon'
import { BaseModel, beforeCreate, belongsTo, column } from '@adonisjs/lucid/orm'
import type { BelongsTo } from '@adonisjs/lucid/types/relations'
import Target from '#models/target'

export type VerificationMethod = 'well_known_file' | 'html_meta_tag' | 'github_repo_binding'
export type VerificationProofStatus = 'pending' | 'verified' | 'revoked' | 'failed'

export default class TargetVerification extends BaseModel {
  @column({ isPrimary: true })
  declare id: string

  @column()
  declare targetId: string

  @column()
  declare workspaceId: string

  @column()
  declare method: VerificationMethod

  @column()
  declare token: string

  @column()
  declare status: VerificationProofStatus

  @column.dateTime()
  declare verifiedAt: DateTime | null

  @column.dateTime()
  declare revokedAt: DateTime | null

  @column.dateTime({ autoCreate: true })
  declare createdAt: DateTime

  @column.dateTime({ autoCreate: true, autoUpdate: true })
  declare updatedAt: DateTime | null

  @belongsTo(() => Target, { foreignKey: 'targetId' })
  declare target: BelongsTo<typeof Target>

  @beforeCreate()
  static assignUuid(verification: TargetVerification) {
    if (!verification.id) {
      verification.id = randomUUID()
    }
  }
}
