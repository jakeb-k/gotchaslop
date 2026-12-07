import { BaseSchema } from '@adonisjs/lucid/schema'

const REMEDIATION_PLANS_TABLE = 'remediation_plans'

export default class extends BaseSchema {
  async up() {
    const hasPrNumber = await this.schema.hasColumn(REMEDIATION_PLANS_TABLE, 'pr_number')
    const hasBranchName = await this.schema.hasColumn(REMEDIATION_PLANS_TABLE, 'branch_name')
    if (hasPrNumber && hasBranchName) return

    this.schema.alterTable(REMEDIATION_PLANS_TABLE, (table) => {
      if (!hasPrNumber) table.integer('pr_number').nullable()
      if (!hasBranchName) table.string('branch_name', 255).nullable()
    })
  }

  async down() {
    const hasPrNumber = await this.schema.hasColumn(REMEDIATION_PLANS_TABLE, 'pr_number')
    const hasBranchName = await this.schema.hasColumn(REMEDIATION_PLANS_TABLE, 'branch_name')
    if (!hasPrNumber && !hasBranchName) return

    this.schema.alterTable(REMEDIATION_PLANS_TABLE, (table) => {
      if (hasBranchName) table.dropColumn('branch_name')
      if (hasPrNumber) table.dropColumn('pr_number')
    })
  }
}
