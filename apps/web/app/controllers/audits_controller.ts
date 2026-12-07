import type { HttpContext } from '@adonisjs/core/http'
import { AuditsHubService } from '../audits/services/audits_hub_service.js'
import { RerunDiffService } from '../remediations/services/rerun_diff_service.js'

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const GEO_HEADER_PATTERN = /^[A-Za-z0-9-]{1,16}$/

const ALLOWED_CLASSIFICATIONS = new Set([
  'all',
  'observed_fact',
  'conditional_signal',
  'cannot_determine',
  'not_assessed',
])
const ALLOWED_SEVERITIES = new Set(['all', 'critical', 'high', 'medium', 'low', 'info'])
const ALLOWED_DISPOSITION_FILTERS = new Set([
  'all',
  'open',
  'false_positive',
  'not_applicable',
  'needs_expert_review',
  'withdrawn',
])

function parseUuidParam(rawId: unknown): string | null {
  if (typeof rawId !== 'string') {
    return null
  }
  return UUID_PATTERN.test(rawId) ? rawId : null
}

function parseGeoHeader(raw: string | undefined): string | undefined {
  if (!raw) return undefined
  const trimmed = raw.trim()
  return GEO_HEADER_PATTERN.test(trimmed) ? trimmed : undefined
}

function parseClosedEnum(raw: unknown, allowed: ReadonlySet<string>): string {
  return typeof raw === 'string' && allowed.has(raw) ? raw : 'all'
}

async function resolveActorWorkspace(auth: HttpContext['auth']): Promise<{ id: string } | null> {
  const user = auth.getUserOrFail()
  const { default: Workspace } = await import('#models/workspace')
  return Workspace.findBy('ownerUserId', user.id)
}

function extractGeoSignals(request: HttpContext['request']): {
  countryHeader?: string
  regionHeader?: string
} {
  const countryHeader = parseGeoHeader(
    request.header('x-vercel-ip-country') ??
      request.header('cf-ipcountry') ??
      request.header('x-geo-country') ??
      request.header('x-country-code')
  )
  const regionHeader = parseGeoHeader(
    request.header('x-vercel-ip-country-region') ??
      request.header('x-geo-region') ??
      request.header('x-region-code')
  )
  return { countryHeader, regionHeader }
}

function renderScopedFailure(
  ctx: Pick<HttpContext, 'request' | 'response' | 'inertia'>,
  status: 403 | 404,
  errorCode: string,
  message: string
) {
  if (ctx.request.accepts(['html', 'json']) === 'json') {
    return ctx.response.status(status).send({ error: errorCode })
  }
  ctx.response.status(status)
  return ctx.inertia.render('errors/not_found', { error: { message } })
}

export default class AuditsController {
  constructor(
    private readonly hubService: AuditsHubService = new AuditsHubService(),
    private readonly resolveWorkspace: (
      auth: HttpContext['auth']
    ) => Promise<{ id: string } | null> = resolveActorWorkspace,
    private readonly diffService: RerunDiffService = new RerunDiffService()
  ) {}

  /**
   * GET /audits — Render the Connected Applications Hub.
   */
  async hub({ auth, request, response, inertia }: HttpContext) {
    const workspace = await this.resolveWorkspace(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const { countryHeader, regionHeader } = extractGeoSignals(request)
    const outcome = await this.hubService.getHubData({
      workspaceId: workspace.id,
      countryHeader,
      regionHeader,
    })

    if (!outcome.ok) {
      return renderScopedFailure(
        { request, response, inertia },
        outcome.status,
        outcome.error,
        'Workspace not found.'
      )
    }

    return inertia.render('audits/hub', outcome.data)
  }

  /**
   * GET /audits/targets/:id — Render the Current Issues Queue for a connected app.
   */
  async queue({ auth, params, request, response, inertia }: HttpContext) {
    const workspace = await this.resolveWorkspace(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const targetId = parseUuidParam(params.id)
    if (!targetId) {
      return response.badRequest({ error: 'invalid_target_id' })
    }

    const qs = request.qs()
    let scanId: string | null = null
    if (qs.scanId !== undefined && qs.scanId !== '') {
      scanId = parseUuidParam(qs.scanId)
      if (!scanId) {
        return response.badRequest({ error: 'invalid_scan_id' })
      }
    }

    const outcome = await this.hubService.getTargetQueueData({
      workspaceId: workspace.id,
      targetId,
      scanId,
      classification: parseClosedEnum(qs.classification, ALLOWED_CLASSIFICATIONS),
      severity: parseClosedEnum(qs.severity, ALLOWED_SEVERITIES),
      dispositionStatus: parseClosedEnum(qs.dispositionStatus, ALLOWED_DISPOSITION_FILTERS),
    })

    if (!outcome.ok) {
      return renderScopedFailure(
        { request, response, inertia },
        outcome.status,
        outcome.error,
        outcome.status === 404
          ? 'Connected application not found in your workspace.'
          : 'You do not have access to this workspace resource.'
      )
    }

    return inertia.render('audits/queue', outcome.data)
  }

  /**
   * GET /audits/scans/:id — Render the 5-bucket Accessible Review Dossier.
   */
  async dossier({ auth, params, request, response, inertia }: HttpContext) {
    const workspace = await this.resolveWorkspace(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const scanExecutionId = parseUuidParam(params.id)
    if (!scanExecutionId) {
      return response.badRequest({ error: 'invalid_scan_id' })
    }

    const outcome = await this.hubService.getScanDossierData({
      workspaceId: workspace.id,
      scanExecutionId,
    })

    if (!outcome.ok) {
      return renderScopedFailure(
        { request, response, inertia },
        outcome.status,
        outcome.error,
        outcome.status === 404
          ? 'Scan dossier not found in your workspace.'
          : 'You do not have access to this workspace resource.'
      )
    }

    return inertia.render('audits/dossier', outcome.data)
  }

  /**
   * GET /audits/scans/:id/diff — Return deterministic rerun diff JSON vs predecessor scan.
   */
  async diff({ auth, params, response }: HttpContext) {
    const workspace = await this.resolveWorkspace(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const scanExecutionId = parseUuidParam(params.id)
    if (!scanExecutionId) {
      return response.badRequest({ error: 'invalid_scan_id' })
    }

    const outcome = await this.diffService.getScanDiff({
      workspaceId: workspace.id,
      scanExecutionId,
    })

    if (!outcome.ok) {
      return response.status(outcome.status).send({ error: outcome.error })
    }

    return response.ok({
      diff: outcome.diff,
      markedRegressionPlansCount: outcome.markedRegressionPlansCount,
    })
  }
}
