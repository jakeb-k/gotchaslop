import type { HttpContext } from '@adonisjs/core/http'
import { DispositionService } from '../services/disposition_service.js'
import { createDispositionValidator } from '../validators/disposition_validator.js'

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

function parseUuidParam(rawId: unknown): string | null {
  if (typeof rawId !== 'string') {
    return null
  }
  return UUID_PATTERN.test(rawId) ? rawId : null
}

export type ActorContextResolver = (
  auth: HttpContext['auth']
) => Promise<{ user: { id: number }; workspace: { id: string } | null }>

async function resolveActorContext(
  auth: HttpContext['auth']
): Promise<{ user: { id: number }; workspace: { id: string } | null }> {
  const user = auth.getUserOrFail()
  const { default: Workspace } = await import('#models/workspace')
  const workspace = await Workspace.findBy('ownerUserId', user.id)
  return { user, workspace }
}

export default class DispositionsController {
  constructor(
    private readonly service: DispositionService = new DispositionService(),
    private readonly resolveActor: ActorContextResolver = resolveActorContext
  ) {}

  /**
   * GET /findings/:id/dispositions — List workspace-scoped dispositions for a finding.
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

    const outcome = await this.service.listDispositionsForFinding({
      workspaceId: workspace.id,
      findingId,
    })

    if (!outcome.ok) {
      return response.status(outcome.status).send({ error: outcome.error })
    }

    return response.ok({ dispositions: outcome.dispositions })
  }

  /**
   * POST /findings/:id/dispositions — Record a workspace-scoped finding disposition
   * with closed status union, non-empty rationale (max 2000), and actor attribution.
   */
  async store({ auth, params, request, response }: HttpContext) {
    const { user, workspace } = await this.resolveActor(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const findingId = parseUuidParam(params.id)
    if (!findingId) {
      return response.badRequest({ error: 'invalid_finding_id' })
    }

    const payload = await request.validateUsing(createDispositionValidator)
    const outcome = await this.service.recordDisposition({
      workspaceId: workspace.id,
      findingId,
      disposition: payload.disposition,
      rationale: payload.rationale,
      actorUserId: user.id,
    })

    if (!outcome.ok) {
      return response.status(outcome.status).send({ error: outcome.error })
    }

    return response.created({ disposition: outcome.disposition })
  }
}
