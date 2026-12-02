import { BaseSchema } from '@adonisjs/lucid/schema'

export default class extends BaseSchema {
  protected tableName = 'artifact_refs'

  async up() {
    this.schema.createTable(this.tableName, (table) => {
      table.uuid('id').primary()
      table
        .uuid('workspace_id')
        .notNullable()
        .references('id')
        .inTable('workspaces')
        .onDelete('CASCADE')
      table
        .uuid('scan_execution_id')
        .notNullable()
        .references('id')
        .inTable('scan_executions')
        .onDelete('CASCADE')
      table.string('kind', 64).notNullable()
      table.text('storage_key').notNullable()
      table.string('content_type', 128).notNullable()
      table.bigInteger('byte_size').notNullable()
      table.string('sha256', 64).notNullable()

      table.timestamp('created_at', { useTz: true }).notNullable()

      table.index(['workspace_id', 'scan_execution_id'], 'artifact_refs_ws_execution_idx')
    })
  }

  async down() {
    this.schema.dropTable(this.tableName)
  }
}
