import { BaseCommand, flags } from '@adonisjs/core/ace'
import type { CommandOptions } from '@adonisjs/core/types/ace'

export default class AuditWork extends BaseCommand {
  static commandName = 'audit:work'
  static description =
    'Run the GotchaSlop asynchronous audit worker loop (DatabaseQueueDriver SKIP LOCKED)'

  static options: CommandOptions = {
    startApp: true,
    staysAlive: false,
  }

  @flags.boolean({
    description: 'Run a single poll cycle and exit (useful for smoke checks and CI)',
    default: false,
  })
  declare once: boolean

  async run() {
    this.logger.info(
      'GotchaSlop audit worker initialised (G0 placeholder; DatabaseQueueDriver polling lands in G1).'
    )

    if (this.once) {
      this.logger.info('Single-cycle mode (--once): no pending jobs claimed. Exiting cleanly.')
      return
    }

    this.logger.info('Use --once for single-cycle smoke execution until DatabaseQueueDriver lands.')
  }
}
