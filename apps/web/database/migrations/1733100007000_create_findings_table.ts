import { BaseSchema } from '@adonisjs/lucid/schema'

export default class extends BaseSchema {
  protected tableName = 'findings'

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
      table.string('rule_id', 120).notNullable()
      table.string('rule_version', 32).notNullable()
      table.string('classification', 32).notNullable()
      table.string('severity', 24).notNullable()
      table.string('title', 255).notNullable()
      table.text('summary').notNullable()
      table.jsonb('redacted_evidence').notNullable()
      table.string('secret_fingerprint_hmac', 128).nullable()

      table.timestamp('created_at', { useTz: true }).notNullable()

      table.index(['workspace_id', 'scan_execution_id'], 'findings_ws_execution_idx')
      table.index(['secret_fingerprint_hmac'], 'findings_secret_hmac_idx')
    })
  }

  async down() {
    this.schema.dropTable(this.tableName)
  }
}
