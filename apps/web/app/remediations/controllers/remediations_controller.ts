import type { HttpContext } from '@adonisjs/core/http'
import { RemediationService } from '../services/remediation_service.js'
import { remediationPlanValidator } from '../validators/remediation_validator.js'

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

function parseUuidParam(rawId: unknown): string | null {
  if (typeof rawId !== 'string') return null
  return UUID_PATTERN.test(rawId) ? rawId : null
}

export type ActorWorkspaceResolver = (
  auth: HttpContext['auth']
) => Promise<{ user: { id: number }; workspace: { id: string } | null }>

async function resolveActorWorkspace(
  auth: HttpContext['auth']
): Promise<{ user: { id: number }; workspace: { id: string } | null }> {
  const user = auth.getUserOrFail()
  const { default: Workspace } = await import('#models/workspace')
  const workspace = await Workspace.findBy('ownerUserId', user.id)
  return { user, workspace }
}

export default class RemediationsController {
  constructor(
    private readonly service: RemediationService = new RemediationService(),
    private readonly resolveActor: ActorWorkspaceResolver = resolveActorWorkspace
  ) {}

  /**
   * GET /findings/:id/remediations — List workspace-scoped remediation plans for a finding.
   */
  async index({ auth, params, response }: HttpContext) {
    const { workspace } = await this.resolveActor(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const findingId = parseUuidParam(params.id)
    if (!findingId) {
      return response.badRequest({ error: 'invalid_finding_id' })
    }

    const outcome = await this.service.listForFinding({
      workspaceId: workspace.id,
      findingId,
    })

    if (!outcome.ok) {
      return response.status(outcome.status).send({ error: outcome.error })
    }

    return response.ok({ remediations: outcome.remediations })
  }

  /**
   * POST /findings/:id/remediations/plan — Build and persist deterministic Fix PR plan
   * and adaptive regression tests without minting write tokens.
   */
  async plan({ auth, params, request, response }: HttpContext) {
    const { workspace } = await this.resolveActor(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const findingId = parseUuidParam(params.id)
    if (!findingId) {
      return response.badRequest({ error: 'invalid_finding_id' })
    }

    const payload = await request.validateUsing(remediationPlanValidator)
    const outcome = await this.service.planForFinding({
      workspaceId: workspace.id,
      findingId,
      platform: payload.platform,
      framework: payload.framework,
      hasCiWorkflows: payload.hasCiWorkflows,
      baseBranch: payload.baseBranch,
      files: payload.files,
    })

    if (!outcome.ok) {
      return response.status(outcome.status).send({ error: outcome.error })
    }

    return response.created({
      remediationPlan: outcome.remediationPlan,
      fixPrPlan: outcome.fixPrPlan,
    })
  }

  /**
   * POST /findings/:id/remediations/pr — Mint scoped PR-write token ONLY on PR creation,
   * enforce sandbox/workspace policies, open Fix PR (Draft when high-risk/no CI), and persist.
   */
  async createPr({ auth, params, request, response }: HttpContext) {
    const { workspace } = await this.resolveActor(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const findingId = parseUuidParam(params.id)
    if (!findingId) {
      return response.badRequest({ error: 'invalid_finding_id' })
    }

    const payload = await request.validateUsing(remediationPlanValidator)
    const outcome = await this.service.createPrForFinding({
      workspaceId: workspace.id,
      findingId,
      platform: payload.platform,
      framework: payload.framework,
      hasCiWorkflows: payload.hasCiWorkflows,
      baseBranch: payload.baseBranch,
      files: payload.files,
    })

    if (!outcome.ok) {
      return response.status(outcome.status).send({
        error: outcome.error,
        ...(outcome.remediationPlan ? { remediationPlan: outcome.remediationPlan } : {}),
      })
    }

    if (outcome.idempotent) {
      return response.ok({
        idempotent: true,
        remediationPlan: outcome.remediationPlan,
        fixPrPlan: outcome.fixPrPlan,
        pr: outcome.pr,
      })
    }

    return response.created({
      remediationPlan: outcome.remediationPlan,
      fixPrPlan: outcome.fixPrPlan,
      pr: outcome.pr,
    })
  }
}
