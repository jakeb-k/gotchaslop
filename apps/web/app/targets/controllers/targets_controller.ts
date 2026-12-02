import { randomBytes } from 'node:crypto'
import type { HttpContext } from '@adonisjs/core/http'
import { isPgUniqueViolation } from '#exceptions/database_errors'
import Target from '#models/target'
import TargetVerification from '#models/target_verification'
import Workspace from '#models/workspace'
import { LucidTargetRepository } from '../repositories/lucid_target_repository.js'
import { isAllowedShowcaseUrl, TargetAuthorityGuard } from '../services/target_authority_guard.js'
import {
  createTargetValidator,
  requestVerificationValidator,
} from '../validators/target_validator.js'

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

function parseTargetIdParam(rawId: unknown): string | null {
  if (typeof rawId !== 'string') {
    return null
  }
  return UUID_PATTERN.test(rawId) ? rawId : null
}

function isExternalOnboardingEnabled(): boolean {
  return process.env.EXTERNAL_ONBOARDING_ENABLED === 'true'
}

function isExternalOnboardingEnabledForWorkspace(workspace: Workspace): boolean {
  return isExternalOnboardingEnabled() && workspace.externalOnboardingEnabled === true
}

async function resolveActorWorkspace(auth: HttpContext['auth']): Promise<Workspace | null> {
  const user = auth.getUserOrFail()
  return Workspace.findBy('ownerUserId', user.id)
}

function serializeTarget(target: Target) {
  return {
    id: target.id,
    workspaceId: target.workspaceId,
    url: target.url,
    kind: target.kind,
    verificationStatus: target.verificationStatus,
    demoSlug: target.demoSlug,
  }
}

export default class TargetsController {
  private buildGuard(workspace: Workspace): TargetAuthorityGuard {
    return new TargetAuthorityGuard(new LucidTargetRepository(), {
      externalOnboardingEnabled: isExternalOnboardingEnabledForWorkspace(workspace),
    })
  }

  /**
   * List targets strictly scoped to the authenticated operator's workspace.
   */
  async index({ auth, response }: HttpContext) {
    const workspace = await resolveActorWorkspace(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const targets = await Target.query()
      .where('workspaceId', workspace.id)
      .orderBy('createdAt', 'desc')

    return response.ok({ targets: targets.map(serializeTarget) })
  }

  /**
   * Register a pre-authorized showcase target or fail-closed external target.
   */
  async store({ auth, request, response }: HttpContext) {
    const workspace = await resolveActorWorkspace(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const payload = await request.validateUsing(createTargetValidator)
    if (payload.kind === 'synthetic_showcase' && !isAllowedShowcaseUrl(payload.url)) {
      return response.unprocessableEntity({ error: 'invalid_showcase_target' })
    }

    if (payload.kind === 'external_url' && !isExternalOnboardingEnabledForWorkspace(workspace)) {
      return response.forbidden({ error: 'external_onboarding_disabled' })
    }

    let target: Target
    try {
      target = await Target.create({
        workspaceId: workspace.id,
        url: payload.url,
        kind: payload.kind,
        verificationStatus: payload.kind === 'synthetic_showcase' ? 'pre_authorized' : 'unverified',
        demoSlug: payload.demoSlug ?? null,
      })
    } catch (error) {
      if (isPgUniqueViolation(error)) {
        return response.conflict({ error: 'target_already_exists' })
      }
      throw error
    }

    return response.created({ target: serializeTarget(target) })
  }

  /**
   * Fetch a single target while enforcing strict workspace isolation.
   */
  async show({ auth, params, response }: HttpContext) {
    const workspace = await resolveActorWorkspace(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const targetId = parseTargetIdParam(params.id)
    if (!targetId) {
      return response.badRequest({ error: 'invalid_target_id' })
    }

    const target = await Target.find(targetId)
    if (!target) {
      return response.notFound({ error: 'target_not_found' })
    }
    if (target.workspaceId !== workspace.id) {
      return response.forbidden({ error: 'forbidden_workspace' })
    }

    return response.ok({ target: serializeTarget(target) })
  }

  /**
   * Request a domain ownership verification challenge for an external target.
   */
  async requestVerification({ auth, params, request, response }: HttpContext) {
    const workspace = await resolveActorWorkspace(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const targetId = parseTargetIdParam(params.id)
    if (!targetId) {
      return response.badRequest({ error: 'invalid_target_id' })
    }

    const payload = await request.validateUsing(requestVerificationValidator)
    const target = await Target.find(targetId)
    if (!target) {
      return response.notFound({ error: 'target_not_found' })
    }
    if (target.workspaceId !== workspace.id) {
      return response.forbidden({ error: 'forbidden_workspace' })
    }
    if (!isExternalOnboardingEnabledForWorkspace(workspace)) {
      return response.forbidden({ error: 'external_onboarding_disabled' })
    }
    if (target.kind !== 'external_url') {
      return response.unprocessableEntity({ error: 'showcase_targets_do_not_require_verification' })
    }

    const verification = await TargetVerification.create({
      targetId: target.id,
      workspaceId: workspace.id,
      method: payload.method,
      token: `gotchaslop-verify-${randomBytes(24).toString('hex')}`,
      status: 'pending',
    })

    return response.created({
      verification: {
        id: verification.id,
        targetId: verification.targetId,
        method: verification.method,
        token: verification.token,
        status: verification.status,
      },
    })
  }

  /**
   * Evaluate fail-closed target scan authority for the authenticated workspace.
   */
  async authorizeScan({ auth, params, response }: HttpContext) {
    const workspace = await resolveActorWorkspace(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const targetId = parseTargetIdParam(params.id)
    if (!targetId) {
      return response.badRequest({ error: 'invalid_target_id' })
    }

    const decision = await this.buildGuard(workspace).authorize({
      actorWorkspaceId: workspace.id,
      targetId,
    })

    if (!decision.allowed) {
      const status = decision.reason === 'target_not_found' ? 404 : 403
      return response.status(status).send({
        allowed: false,
        reason: decision.reason,
      })
    }

    return response.ok({
      allowed: true,
      reason: decision.reason,
      targetId: decision.target.id,
    })
  }
}
