import { BaseSchema } from '@adonisjs/lucid/schema'

export default class extends BaseSchema {
  protected tableName = 'target_verifications'

  async up() {
    this.schema.createTable(this.tableName, (table) => {
      table.uuid('id').primary()
      table.uuid('target_id').notNullable().references('id').inTable('targets').onDelete('CASCADE')
      table
        .uuid('workspace_id')
        .notNullable()
        .references('id')
        .inTable('workspaces')
        .onDelete('CASCADE')
      table
        .enu('method', ['well_known_file', 'html_meta_tag', 'github_repo_binding'], {
          useNative: false,
          enumName: 'target_verification_method_check',
        })
        .notNullable()
      table.string('token', 255).notNullable()
      table
        .enu('status', ['pending', 'verified', 'revoked', 'failed'], {
          useNative: false,
          enumName: 'target_verification_proof_status_check',
        })
        .notNullable()
        .defaultTo('pending')
      table.timestamp('verified_at', { useTz: true }).nullable()
      table.timestamp('revoked_at', { useTz: true }).nullable()

      table.timestamp('created_at', { useTz: true }).notNullable()
      table.timestamp('updated_at', { useTz: true }).nullable()

      table.index(['target_id', 'workspace_id', 'status'], 'target_verifications_lookup_idx')
    })
  }

  async down() {
    this.schema.dropTable(this.tableName)
  }
}
