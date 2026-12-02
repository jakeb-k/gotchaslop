import { BaseSchema } from '@adonisjs/lucid/schema'

export default class extends BaseSchema {
  protected tableName = 'targets'

  async up() {
    this.schema.createTable(this.tableName, (table) => {
      table.uuid('id').primary()
      table
        .uuid('workspace_id')
        .notNullable()
        .references('id')
        .inTable('workspaces')
        .onDelete('CASCADE')
      table.text('url').notNullable()
      table
        .enu('kind', ['synthetic_showcase', 'external_url'], {
          useNative: false,
          enumName: 'target_kind_check',
        })
        .notNullable()
      table
        .enu('verification_status', ['pre_authorized', 'unverified', 'verified', 'revoked'], {
          useNative: false,
          enumName: 'target_verification_status_check',
        })
        .notNullable()
        .defaultTo('unverified')
      table.string('demo_slug', 120).nullable()

      table.timestamp('created_at', { useTz: true }).notNullable()
      table.timestamp('updated_at', { useTz: true }).nullable()

      table.index(['workspace_id', 'kind'], 'targets_workspace_kind_idx')
      table.unique(['workspace_id', 'url'], { indexName: 'targets_workspace_url_unique' })
    })
  }

  async down() {
    this.schema.dropTable(this.tableName)
  }
}
