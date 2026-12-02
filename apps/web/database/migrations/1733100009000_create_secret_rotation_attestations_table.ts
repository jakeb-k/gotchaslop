import { BaseSchema } from '@adonisjs/lucid/schema'

export default class extends BaseSchema {
  protected tableName = 'secret_rotation_attestations'

  async up() {
    this.schema.createTable(this.tableName, (table) => {
      table.uuid('id').primary()
      table
        .uuid('workspace_id')
        .notNullable()
        .references('id')
        .inTable('workspaces')
        .onDelete('CASCADE')
      table.uuid('target_id').notNullable().references('id').inTable('targets').onDelete('CASCADE')
      table.string('secret_fingerprint_hmac', 128).notNullable()
      table
        .integer('attested_by_user_id')
        .unsigned()
        .nullable()
        .references('id')
        .inTable('users')
        .onDelete('SET NULL')
      table.timestamp('attested_at', { useTz: true }).notNullable()

      table.timestamp('created_at', { useTz: true }).notNullable()

      table.unique(['target_id', 'secret_fingerprint_hmac'], {
        indexName: 'secret_rotation_target_fingerprint_unique',
      })
      table.index(['workspace_id'], 'secret_rotation_ws_idx')
    })
  }

  async down() {
    this.schema.dropTable(this.tableName)
  }
}
