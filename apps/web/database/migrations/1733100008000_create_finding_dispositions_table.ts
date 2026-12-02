import { BaseSchema } from '@adonisjs/lucid/schema'

export default class extends BaseSchema {
  protected tableName = 'finding_dispositions'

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
        .uuid('finding_id')
        .notNullable()
        .references('id')
        .inTable('findings')
        .onDelete('CASCADE')
      table
        .enu(
          'disposition',
          ['false_positive', 'not_applicable', 'needs_expert_review', 'withdrawn'],
          {
            useNative: false,
            enumName: 'finding_disposition_check',
          }
        )
        .notNullable()
      table.text('note').nullable()
      table
        .integer('actor_user_id')
        .unsigned()
        .nullable()
        .references('id')
        .inTable('users')
        .onDelete('SET NULL')

      table.timestamp('created_at', { useTz: true }).notNullable()
      table.timestamp('updated_at', { useTz: true }).nullable()

      table.index(['workspace_id', 'finding_id'], 'finding_dispositions_ws_finding_idx')
    })
  }

  async down() {
    this.schema.dropTable(this.tableName)
  }
}
