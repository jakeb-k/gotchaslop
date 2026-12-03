import type { HttpContext } from '@adonisjs/core/http'
import Workspace from '#models/workspace'
import { LucidTargetRepository } from '../../targets/repositories/lucid_target_repository.js'
import { TargetAuthorityGuard } from '../../targets/services/target_authority_guard.js'
import { DatabaseQueueDriver } from '../drivers/database_queue_driver.js'
import { PurgeService } from '../services/purge_service.js'
import {
  LucidScanDispatchRepository,
  ScanDispatchService,
} from '../services/scan_dispatch_service.js'
import { dispatchScanValidator } from '../validators/scan_validator.js'

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

function parseUuidParam(rawId: unknown): string | null {
  if (typeof rawId !== 'string') {
    return null
  }
  return UUID_PATTERN.test(rawId) ? rawId : null
}

function isExternalOnboardingEnabledForWorkspace(workspace: Workspace): boolean {
  return (
    process.env.EXTERNAL_ONBOARDING_ENABLED === 'true' &&
    workspace.externalOnboardingEnabled === true
  )
}

async function resolveActorWorkspace(auth: HttpContext['auth']): Promise<Workspace | null> {
  const user = auth.getUserOrFail()
  return Workspace.findBy('ownerUserId', user.id)
}

function respondForPurgeOutcome(
  response: HttpContext['response'],
  outcome: Awaited<ReturnType<PurgeService['purgeScan']>>,
  notFoundError: string
) {
  if (outcome.status === 'not_found') {
    return response.notFound({ error: notFoundError })
  }
  if (outcome.status === 'forbidden_workspace') {
    return response.forbidden({ error: 'forbidden_workspace' })
  }
  if (outcome.status === 'retry_pending') {
    return response.serviceUnavailable({
      deleted: false,
      error: 'artifact_deletion_retry_pending',
      status: outcome.status,
      deletionEventId: outcome.deletionEventId,
      remainingStorageKeys: outcome.remainingStorageKeys,
      backupExpiryAt: outcome.backupExpiryAt?.toISOString() ?? null,
    })
  }
  return response.ok({
    deleted: true,
    status: outcome.status,
    deletionEventId: outcome.deletionEventId,
    deletedArtifactCount: outcome.deletedArtifactCount,
    backupExpiryAt: outcome.backupExpiryAt?.toISOString() ?? null,
  })
}

export default class ScansController {
  private readonly queueDriver: DatabaseQueueDriver
  private readonly purgeService: PurgeService

  constructor(
    purgeService?: PurgeService,
    queueDriver: DatabaseQueueDriver = new DatabaseQueueDriver()
  ) {
    this.queueDriver = queueDriver
    this.purgeService =
      purgeService ?? new PurgeService(undefined, undefined, { queueDriver: this.queueDriver })
  }

  /**
   * POST /targets/:id/scans — Enforce target authority, create a queued scan execution,
   * and enqueue the audit job onto DatabaseQueueDriver.
   */
  async store({ auth, params, request, response }: HttpContext) {
    const workspace = await resolveActorWorkspace(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const targetId = parseUuidParam(params.id)
    if (!targetId) {
      return response.badRequest({ error: 'invalid_target_id' })
    }

    const payload = await request.validateUsing(dispatchScanValidator)
    const guard = new TargetAuthorityGuard(new LucidTargetRepository(), {
      externalOnboardingEnabled: isExternalOnboardingEnabledForWorkspace(workspace),
    })
    const dispatcher = new ScanDispatchService(
      guard,
      new LucidScanDispatchRepository(),
      this.queueDriver
    )
    const outcome = await dispatcher.dispatchScan({
      workspaceId: workspace.id,
      targetId,
      jurisdiction: payload.jurisdiction,
    })

    if (!outcome.ok) {
      return response.status(outcome.status).send({ error: outcome.error })
    }

    return response.accepted({
      scanExecutionId: outcome.scanExecutionId,
      jobId: outcome.jobId,
      status: outcome.status,
    })
  }

  /**
   * DELETE /scans/:id — Retryable workspace-scoped purge of S3 artifacts + DB records.
   */
  async destroyScan({ auth, params, response }: HttpContext) {
    const workspace = await resolveActorWorkspace(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const scanExecutionId = parseUuidParam(params.id)
    if (!scanExecutionId) {
      return response.badRequest({ error: 'invalid_scan_id' })
    }

    const outcome = await this.purgeService.purgeScan({
      workspaceId: workspace.id,
      scanExecutionId,
    })
    return respondForPurgeOutcome(response, outcome, 'scan_not_found')
  }

  /**
   * DELETE /targets/:id — Retryable workspace-scoped purge of a target, its scans, and artifacts.
   */
  async destroyTarget({ auth, params, response }: HttpContext) {
    const workspace = await resolveActorWorkspace(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const targetId = parseUuidParam(params.id)
    if (!targetId) {
      return response.badRequest({ error: 'invalid_target_id' })
    }

    const outcome = await this.purgeService.purgeTarget({
      workspaceId: workspace.id,
      targetId,
    })
    return respondForPurgeOutcome(response, outcome, 'target_not_found')
  }
}
