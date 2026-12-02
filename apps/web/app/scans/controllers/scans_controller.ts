import type { HttpContext } from '@adonisjs/core/http'
import Workspace from '#models/workspace'
import { PurgeService } from '../services/purge_service.js'

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

function parseUuidParam(rawId: unknown): string | null {
  if (typeof rawId !== 'string') {
    return null
  }
  return UUID_PATTERN.test(rawId) ? rawId : null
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
  constructor(private readonly purgeService: PurgeService = new PurgeService()) {}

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
