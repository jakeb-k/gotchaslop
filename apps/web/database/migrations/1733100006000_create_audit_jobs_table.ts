import { BaseSchema } from '@adonisjs/lucid/schema'

export default class extends BaseSchema {
  protected tableName = 'audit_jobs'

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
      table.string('status', 32).notNullable().defaultTo('queued')
      table.jsonb('payload').notNullable()
      table.integer('attempts').notNullable().defaultTo(0)
      table.integer('max_attempts').notNullable().defaultTo(3)
      table.timestamp('locked_at', { useTz: true }).nullable()
      table.string('locked_by', 120).nullable()
      table.timestamp('available_at', { useTz: true }).notNullable()
      table.text('last_error').nullable()

      table.timestamp('created_at', { useTz: true }).notNullable()
      table.timestamp('updated_at', { useTz: true }).nullable()

      table.index(['status', 'available_at'], 'audit_jobs_status_available_idx')
      table.index(['workspace_id', 'scan_execution_id'], 'audit_jobs_ws_execution_idx')
    })
  }

  async down() {
    this.schema.dropTable(this.tableName)
  }
}
