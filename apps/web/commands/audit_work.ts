import { randomUUID } from 'node:crypto'
import { BaseCommand, flags } from '@adonisjs/core/ace'
import type { CommandOptions } from '@adonisjs/core/types/ace'
import { DatabaseQueueDriver } from '../app/scans/drivers/database_queue_driver.js'
import { AuditWorkerLoop } from '../app/scans/services/audit_worker_loop.js'
import { StaleLockReaper } from '../app/scans/services/stale_lock_reaper.js'

function parsePositiveInt(raw: number | undefined, fallback: number): number {
  if (typeof raw !== 'number' || !Number.isFinite(raw) || raw < 1) {
    return fallback
  }
  return Math.floor(raw)
}

export default class AuditWork extends BaseCommand {
  static commandName = 'audit:work'
  static description =
    'Run the GotchaSlop asynchronous audit worker loop (DatabaseQueueDriver SKIP LOCKED)'

  static options: CommandOptions = {
    startApp: true,
    staysAlive: true,
  }

  @flags.boolean({
    description: 'Run a single poll + reaper cycle and exit cleanly',
    default: false,
  })
  declare once: boolean

  @flags.number({
    description: 'Maximum concurrent active audit jobs for this worker process',
    default: 2,
  })
  declare concurrency: number

  @flags.number({
    description: 'Polling interval in milliseconds for continuous worker mode',
    default: 1500,
  })
  declare pollIntervalMs: number

  override get staysAlive(): boolean {
    return !this.once
  }

  async run() {
    const concurrency = parsePositiveInt(this.concurrency, 2)
    const pollIntervalMs = parsePositiveInt(this.pollIntervalMs, 1500)
    const workerId = `worker-${process.pid}-${randomUUID().slice(0, 8)}`

    const queueDriver = new DatabaseQueueDriver(undefined, {
      maxGlobalConcurrency: concurrency,
    })
    const reaper = new StaleLockReaper()
    const loop = new AuditWorkerLoop(queueDriver, reaper, {
      workerId,
      concurrency,
      pollIntervalMs,
      logger: this.logger,
    })

    if (this.once) {
      const cycle = await loop.runOnce()
      this.logger.info(
        `Single-cycle mode (--once): reaped=${cycle.reaped.requeuedJobIds.length + cycle.reaped.failedJobIds.length}, claimed=${cycle.claimedCount}, completed=${cycle.completedCount}, failed=${cycle.failedCount}.`
      )
      return
    }

    let shutdownPromise: Promise<void> | null = null
    const shutdown = (signal: string): Promise<void> => {
      if (shutdownPromise) {
        return shutdownPromise
      }
      this.logger.info(`Received ${signal}; draining active jobs before exit...`)
      shutdownPromise = (async () => {
        await loop.stop()
        await this.terminate()
      })().catch((error: unknown) => {
        const message = error instanceof Error ? error.message : String(error)
        this.logger.error(`Worker shutdown error: ${message}`)
      })
      return shutdownPromise
    }

    process.once('SIGTERM', () => {
      void shutdown('SIGTERM')
    })
    process.once('SIGINT', () => {
      void shutdown('SIGINT')
    })

    this.logger.info(
      `GotchaSlop audit worker ${workerId} polling (concurrency=${concurrency}, interval=${pollIntervalMs}ms).`
    )
    await loop.start()
  }
}
