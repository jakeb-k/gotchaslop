import { BaseSchema } from '@adonisjs/lucid/schema'

export default class extends BaseSchema {
  protected tableName = 'deletion_events'

  async up() {
    this.schema.createTable(this.tableName, (table) => {
      table.uuid('id').primary()
      table
        .uuid('workspace_id')
        .nullable()
        .references('id')
        .inTable('workspaces')
        .onDelete('SET NULL')
      table.string('resource_type', 48).notNullable()
      table.uuid('resource_id').notNullable()
      table.string('status', 32).notNullable()
      table.timestamp('backup_expiry_at', { useTz: true }).nullable()
      table.timestamp('completed_at', { useTz: true }).nullable()

      table.timestamp('created_at', { useTz: true }).notNullable()

      table.index(['workspace_id', 'resource_type', 'resource_id'], 'deletion_events_lookup_idx')
    })
  }

  async down() {
    this.schema.dropTable(this.tableName)
  }
}
