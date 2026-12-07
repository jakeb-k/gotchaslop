import { BaseSchema } from '@adonisjs/lucid/schema'

const TABLE_NAME = 'secret_rotation_attestations'

export default class extends BaseSchema {
  async up() {
    const hasProviderNote = await this.schema.hasColumn(TABLE_NAME, 'provider_note')
    if (hasProviderNote) return

    this.schema.alterTable(TABLE_NAME, (table) => {
      table.string('provider_note', 500).nullable()
    })
  }

  async down() {
    const hasProviderNote = await this.schema.hasColumn(TABLE_NAME, 'provider_note')
    if (!hasProviderNote) return

    this.schema.alterTable(TABLE_NAME, (table) => {
      table.dropColumn('provider_note')
    })
  }
}
