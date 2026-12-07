import type { HttpContext } from '@adonisjs/core/http'
import { RotationAttestationService } from '../services/rotation_attestation_service.js'
import { createRotationAttestationValidator } from '../validators/rotation_attestation_validator.js'

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

function parseUuidParam(rawId: unknown): string | null {
  if (typeof rawId !== 'string') return null
  return UUID_PATTERN.test(rawId) ? rawId : null
}

export type RotationActorResolver = (
  auth: HttpContext['auth']
) => Promise<{ user: { id: number }; workspace: { id: string } | null }>

async function resolveRotationActor(
  auth: HttpContext['auth']
): Promise<{ user: { id: number }; workspace: { id: string } | null }> {
  const user = auth.getUserOrFail()
  const { default: Workspace } = await import('#models/workspace')
  const workspace = await Workspace.findBy('ownerUserId', user.id)
  return { user, workspace }
}

export default class RotationAttestationsController {
  constructor(
    private readonly service: RotationAttestationService = new RotationAttestationService(),
    private readonly resolveActor: RotationActorResolver = resolveRotationActor
  ) {}

  /**
   * GET /targets/:id/rotations — List workspace-scoped key-rotation attestations for a target.
   */
  async index({ auth, params, response }: HttpContext) {
    const { workspace } = await this.resolveActor(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const targetId = parseUuidParam(params.id)
    if (!targetId) {
      return response.badRequest({ error: 'invalid_target_id' })
    }

    const outcome = await this.service.listForTarget({
      workspaceId: workspace.id,
      targetId,
    })

    if (!outcome.ok) {
      return response.status(outcome.status).send({ error: outcome.error })
    }

    return response.ok({ attestations: outcome.attestations })
  }

  /**
   * POST /targets/:id/rotations — Confirm rotation of a leaked credential by HMAC fingerprint.
   */
  async store({ auth, params, request, response }: HttpContext) {
    const { user, workspace } = await this.resolveActor(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const targetId = parseUuidParam(params.id)
    if (!targetId) {
      return response.badRequest({ error: 'invalid_target_id' })
    }

    const payload = await request.validateUsing(createRotationAttestationValidator)
    const outcome = await this.service.recordAttestation({
      workspaceId: workspace.id,
      targetId,
      secretFingerprintHmac: payload.secretFingerprintHmac,
      providerNote: payload.providerNote,
      attestedByUserId: user.id,
    })

    if (!outcome.ok) {
      return response.status(outcome.status).send({ error: outcome.error })
    }

    return response.created({ attestation: outcome.attestation })
  }
}
