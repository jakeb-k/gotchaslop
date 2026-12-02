import { BaseSchema } from '@adonisjs/lucid/schema'

export default class extends BaseSchema {
  protected tableName = 'scan_executions'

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
      table
        .uuid('predecessor_execution_id')
        .nullable()
        .references('id')
        .inTable('scan_executions')
        .onDelete('SET NULL')
      table.string('jurisdiction', 32).notNullable()
      table.string('status', 48).notNullable().defaultTo('queued')
      table.timestamp('started_at', { useTz: true }).nullable()
      table.timestamp('completed_at', { useTz: true }).nullable()
      table.jsonb('summary').nullable()

      table.timestamp('created_at', { useTz: true }).notNullable()

      table.index(['workspace_id', 'target_id', 'created_at'], 'scan_executions_ws_target_idx')
    })
  }

  async down() {
    this.schema.dropTable(this.tableName)
  }
}
