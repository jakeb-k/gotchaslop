import { BaseSchema } from '@adonisjs/lucid/schema'

export default class extends BaseSchema {
  protected tableName = 'remediation_plans'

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
      table
        .uuid('finding_id')
        .notNullable()
        .references('id')
        .inTable('findings')
        .onDelete('CASCADE')
      table.string('confidence_level', 48).notNullable()
      table.string('regression_risk_tier', 48).notNullable()
      table.string('status', 48).notNullable().defaultTo('draft')
      table.text('pr_url').nullable()
      table.text('builder_prompt').notNullable()
      table.jsonb('proposed_tests').nullable()

      table.timestamp('created_at', { useTz: true }).notNullable()
      table.timestamp('updated_at', { useTz: true }).nullable()

      table.index(
        ['workspace_id', 'scan_execution_id', 'finding_id'],
        'remediation_plans_ws_exec_finding_idx'
      )
    })
  }

  async down() {
    this.schema.dropTable(this.tableName)
  }
}
