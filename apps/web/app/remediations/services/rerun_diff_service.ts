import { randomBytes } from 'node:crypto'
import { Redactor } from '@gotchaslop/audit-engine/redactor'
import {
  computeRerunDiff,
  type RerunDiffFindingSummary,
  type RerunDiffResult,
} from '@gotchaslop/audit-engine/remediation'
import type {
  AuditsHubRepository,
  StoredFindingRecord,
  StoredScanExecutionRecord,
} from '../../audits/repositories/audits_hub_repository.js'
import type { RerunDiffDto } from '../../audits/types.js'
import { LucidRerunDiffRepository } from '../repositories/lucid_rerun_diff_repository.js'
import type { RerunDiffRepository } from '../repositories/rerun_diff_repository.js'

export interface RerunDiffServiceOptions {
  redactionServerKey?: string
}

export type GetScanDiffOutcome =
  | { ok: true; diff: RerunDiffDto | null; markedRegressionPlansCount: number }
  | { ok: false; status: 403 | 404; error: 'scan_not_found' | 'forbidden_workspace' }

const DIFFABLE_SCAN_STATUSES = new Set(['completed', 'incomplete_blocked_by_control'])

function scrubDiffItem(
  item: RerunDiffFindingSummary,
  redactor: Redactor,
  targetId: string,
  serverKey: string
): RerunDiffFindingSummary {
  return {
    ...item,
    id: redactor.redactString(item.id, { targetId, serverKey }).text,
    findingKey: redactor.redactString(item.findingKey, { targetId, serverKey }).text,
    title: redactor.redactString(item.title, { targetId, serverKey }).text,
    location: item.location
      ? redactor.redactString(item.location, { targetId, serverKey }).text
      : null,
  }
}

export function buildScrubbedRerunDiffDto(params: {
  predecessorExecutionId: string
  currentExecutionId: string
  rawDiff: RerunDiffResult
  redactor: Redactor
  targetId: string
  serverKey: string
}): RerunDiffDto {
  const scrub = (item: RerunDiffFindingSummary) =>
    scrubDiffItem(item, params.redactor, params.targetId, params.serverKey)

  return {
    predecessorExecutionId: params.predecessorExecutionId,
    currentExecutionId: params.currentExecutionId,
    resolved: params.rawDiff.resolved.map(scrub),
    persisting: params.rawDiff.persisting.map(scrub),
    regressed: params.rawDiff.regressed.map(scrub),
    rotationRequired: params.rawDiff.rotationRequired.map(scrub),
    resolvedCount: params.rawDiff.resolvedCount,
    persistingCount: params.rawDiff.persistingCount,
    regressedCount: params.rawDiff.regressedCount,
    rotationRequiredCount: params.rawDiff.rotationRequiredCount,
    isDeterministicMatch: params.rawDiff.isDeterministicMatch,
  }
}

export async function computeDossierRerunDiffFromHub(params: {
  repository: AuditsHubRepository
  workspaceId: string
  scan: StoredScanExecutionRecord
  currentFindings: readonly StoredFindingRecord[]
  attestedSet: ReadonlySet<string>
  redactor: Redactor
  serverKey: string
}): Promise<RerunDiffDto | null> {
  if (!DIFFABLE_SCAN_STATUSES.has(params.scan.status)) return null

  const predecessorId = params.scan.predecessorExecutionId
  if (!predecessorId) return null

  const predecessorScan = await params.repository.findScanById(predecessorId)
  if (
    !predecessorScan ||
    predecessorScan.workspaceId !== params.workspaceId ||
    predecessorScan.targetId !== params.scan.targetId
  ) {
    return null
  }

  const predecessorFindings = await params.repository.listFindingsByScanIds(params.workspaceId, [
    predecessorScan.id,
  ])
  const rawDiff = computeRerunDiff({
    predecessorFindings,
    currentFindings: params.currentFindings,
    attestedFingerprints: params.attestedSet,
  })

  if (rawDiff.regressedCount > 0 && params.repository.markPlansRegressionDetected) {
    await params.repository.markPlansRegressionDetected(params.workspaceId, [
      predecessorScan.id,
      params.scan.id,
    ])
  }

  return buildScrubbedRerunDiffDto({
    predecessorExecutionId: predecessorScan.id,
    currentExecutionId: params.scan.id,
    rawDiff,
    redactor: params.redactor,
    targetId: params.scan.targetId,
    serverKey: params.serverKey,
  })
}

/**
 * Loads predecessor & current scans within a workspace (IDOR-checked), computes the
 * deterministic rerun diff, scrubs all outputs, and marks associated remediation plans
 * `'regression_detected'` whenever `regressedCount > 0` (Contracts C05, C09, K12).
 */
export class RerunDiffService {
  private readonly fallbackKey: string

  constructor(
    private readonly repository: RerunDiffRepository = new LucidRerunDiffRepository(),
    private readonly options: RerunDiffServiceOptions = {},
    private readonly redactor: Redactor = new Redactor()
  ) {
    this.fallbackKey = randomBytes(32).toString('hex')
  }

  private getServerKey(): string {
    return (
      this.options.redactionServerKey ??
      process.env.REDACTION_HMAC_KEY ??
      process.env.APP_KEY ??
      this.fallbackKey
    )
  }

  async getScanDiff(input: {
    workspaceId: string
    scanExecutionId: string
  }): Promise<GetScanDiffOutcome> {
    const currentScan = await this.repository.findScanById(input.scanExecutionId)
    if (!currentScan) {
      return { ok: false, status: 404, error: 'scan_not_found' }
    }
    if (currentScan.workspaceId !== input.workspaceId) {
      return { ok: false, status: 403, error: 'forbidden_workspace' }
    }
    if (!DIFFABLE_SCAN_STATUSES.has(currentScan.status)) {
      return { ok: true, diff: null, markedRegressionPlansCount: 0 }
    }
    if (!currentScan.predecessorExecutionId) {
      return { ok: true, diff: null, markedRegressionPlansCount: 0 }
    }

    const predecessorScan = await this.repository.findScanById(currentScan.predecessorExecutionId)
    if (
      !predecessorScan ||
      predecessorScan.workspaceId !== input.workspaceId ||
      predecessorScan.targetId !== currentScan.targetId
    ) {
      return { ok: true, diff: null, markedRegressionPlansCount: 0 }
    }

    const [predecessorFindings, currentFindings, attestedFingerprints] = await Promise.all([
      this.repository.listFindingsByScanId(input.workspaceId, predecessorScan.id),
      this.repository.listFindingsByScanId(input.workspaceId, currentScan.id),
      this.repository.listAttestedFingerprints(input.workspaceId, currentScan.targetId),
    ])

    const rawDiff = computeRerunDiff({
      predecessorFindings,
      currentFindings,
      attestedFingerprints,
    })

    let markedRegressionPlansCount = 0
    if (rawDiff.regressedCount > 0) {
      markedRegressionPlansCount = await this.repository.markPlansRegressionDetected(
        input.workspaceId,
        [predecessorScan.id, currentScan.id]
      )
    }

    const diff = buildScrubbedRerunDiffDto({
      predecessorExecutionId: predecessorScan.id,
      currentExecutionId: currentScan.id,
      rawDiff,
      redactor: this.redactor,
      targetId: currentScan.targetId,
      serverKey: this.getServerKey(),
    })

    return { ok: true, diff, markedRegressionPlansCount }
  }
}
