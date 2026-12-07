import { randomBytes } from 'node:crypto'
import { preloadJurisdictionDetails } from '@gotchaslop/audit-engine'
import { Redactor } from '@gotchaslop/audit-engine/redactor'
import { computeDossierRerunDiffFromHub } from '../../remediations/services/rerun_diff_service.js'
import type {
  AuditsHubRepository,
  StoredScanExecutionRecord,
} from '../repositories/audits_hub_repository.js'
import { LucidAuditsHubRepository } from '../repositories/lucid_audits_hub_repository.js'
import type { DossierPageProps, HubPageProps, QueuePageProps } from '../types.js'
import {
  countPendingKeyRotations,
  extractConnectedRepo,
  summarizeFixPrs,
} from './audits_hub_helpers.js'
import {
  buildDossierBuckets,
  buildDossierScanDto,
  buildQueueFilters,
  buildQueueIssueItem,
  buildQueueTargetDto,
  buildTargetSummary,
  groupByFindingId,
  mapScanBrief,
} from './audits_hub_projections.js'

const RESULTS_SCAN_STATUSES = new Set(['completed', 'incomplete_blocked_by_control'])

function computeHubTotals(targets: HubPageProps['targets']): HubPageProps['totals'] {
  return {
    connectedTargets: targets.length,
    openIssues: targets.reduce((acc, item) => acc + item.openIssueCount, 0),
    pendingKeyRotations: targets.reduce((acc, item) => acc + item.pendingKeyRotationsCount, 0),
    openFixPrs: targets.reduce((acc, item) => acc + item.fixPrSummary.prOpenedCount, 0),
  }
}

export interface AuditsHubServiceOptions {
  redactionServerKey?: string
}

export type HubOutcome =
  { ok: true; data: HubPageProps } | { ok: false; status: 403 | 404; error: 'workspace_not_found' }

export type QueueOutcome =
  | { ok: true; data: QueuePageProps }
  | { ok: false; status: 403 | 404; error: 'target_not_found' | 'forbidden_workspace' }

export type DossierOutcome =
  | { ok: true; data: DossierPageProps }
  | { ok: false; status: 403 | 404; error: 'scan_not_found' | 'forbidden_workspace' }

/**
 * Produces strictly workspace-isolated, secret-redacted read models for the
 * Connected Applications Hub, Current Issues Queue, and 5-bucket Review Dossier.
 */
export class AuditsHubService {
  private readonly fallbackKey: string

  constructor(
    private readonly repository: AuditsHubRepository = new LucidAuditsHubRepository(),
    private readonly options: AuditsHubServiceOptions = {},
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

  private async loadScanDetailsBundle(workspaceId: string, targetId: string, scanIds: string[]) {
    const [findings, plans, attestations] = await Promise.all([
      this.repository.listFindingsByScanIds(workspaceId, scanIds),
      this.repository.listRemediationPlansByScanIds(workspaceId, scanIds),
      this.repository.listRotationAttestationsByWorkspace(workspaceId),
    ])
    const dispositions = await this.repository.listDispositionsByFindingIds(
      workspaceId,
      findings.map((f) => f.id)
    )
    const attestedSet = new Set(
      attestations.filter((a) => a.targetId === targetId).map((a) => a.secretFingerprintHmac)
    )
    const plansByFinding = new Map<string, (typeof plans)[number]>()
    for (const plan of plans) {
      if (!plansByFinding.has(plan.findingId)) {
        plansByFinding.set(plan.findingId, plan)
      }
    }
    return {
      findings,
      plans,
      dispositionsByFinding: groupByFindingId(dispositions),
      plansByFinding,
      attestedSet,
    }
  }

  async getHubData(input: {
    workspaceId: string
    countryHeader?: string
    regionHeader?: string
  }): Promise<HubOutcome> {
    const workspace = await this.repository.findWorkspaceById(input.workspaceId)
    if (!workspace) return { ok: false, status: 403, error: 'workspace_not_found' }

    const [targets, bindings, scans, attestations] = await Promise.all([
      this.repository.listTargetsByWorkspace(workspace.id),
      this.repository.listRepoBindingsByWorkspace(workspace.id),
      this.repository.listScansByWorkspace(workspace.id),
      this.repository.listRotationAttestationsByWorkspace(workspace.id),
    ])

    const latestScanByTarget = new Map<string, StoredScanExecutionRecord>()
    const latestResultsScanByTarget = new Map<string, StoredScanExecutionRecord>()
    for (const scan of scans) {
      if (!latestScanByTarget.has(scan.targetId)) latestScanByTarget.set(scan.targetId, scan)
      if (RESULTS_SCAN_STATUSES.has(scan.status) && !latestResultsScanByTarget.has(scan.targetId)) {
        latestResultsScanByTarget.set(scan.targetId, scan)
      }
    }

    const resultsScanIds = [...latestResultsScanByTarget.values()].map((s) => s.id)
    const [findings, plans] = await Promise.all([
      this.repository.listFindingsByScanIds(workspace.id, resultsScanIds),
      this.repository.listRemediationPlansByScanIds(workspace.id, resultsScanIds),
    ])
    const dispositions = await this.repository.listDispositionsByFindingIds(
      workspace.id,
      findings.map((f) => f.id)
    )

    const serverKey = this.getServerKey()
    const dispositionsByFinding = groupByFindingId(dispositions)
    const targetSummaries = targets.map((target) => {
      const lastScan = latestScanByTarget.get(target.id) ?? null
      const resultsScan = latestResultsScanByTarget.get(target.id) ?? null
      const targetFindings = resultsScan
        ? findings.filter((f) => f.scanExecutionId === resultsScan.id)
        : []
      const targetPlans = resultsScan
        ? plans.filter((p) => p.scanExecutionId === resultsScan.id)
        : []
      const attestedSet = new Set(
        attestations.filter((a) => a.targetId === target.id).map((a) => a.secretFingerprintHmac)
      )
      return buildTargetSummary({
        target,
        connectedRepo: extractConnectedRepo(bindings, target.id),
        lastScan,
        targetFindings,
        targetPlans,
        dispositionsByFinding,
        attestedSet,
        redactor: this.redactor,
        serverKey,
      })
    })

    const geo = preloadJurisdictionDetails(input.countryHeader, input.regionHeader)
    return {
      ok: true,
      data: {
        workspace,
        targets: targetSummaries,
        totals: computeHubTotals(targetSummaries),
        jurisdictionLauncher: {
          defaultJurisdiction: geo.jurisdiction,
          matchedCountry: geo.matchedCountry,
          matchedRegion: geo.matchedRegion,
          defaultedToFallback: geo.defaultedToFallback,
          scopeBoundaryNote: geo.scopeBoundaryNote,
          availableProfiles: ['AU', 'US-Federal', 'US-CA'],
        },
      },
    }
  }

  async getTargetQueueData(input: {
    workspaceId: string
    targetId: string
    scanId?: string | null
    classification?: string
    severity?: string
    dispositionStatus?: string
  }): Promise<QueueOutcome> {
    const target = await this.repository.findTargetById(input.targetId)
    if (!target) return { ok: false, status: 404, error: 'target_not_found' }
    if (target.workspaceId !== input.workspaceId) {
      return { ok: false, status: 403, error: 'forbidden_workspace' }
    }

    const [bindings, scans] = await Promise.all([
      this.repository.listRepoBindingsByWorkspace(input.workspaceId),
      this.repository.listScansByTarget(input.workspaceId, target.id),
    ])
    const latestResultsScan = scans.find((s) => RESULTS_SCAN_STATUSES.has(s.status)) ?? null
    const selectedScan =
      (input.scanId ? scans.find((s) => s.id === input.scanId) : undefined) ??
      latestResultsScan ??
      scans[0] ??
      null
    const bundle = await this.loadScanDetailsBundle(
      input.workspaceId,
      target.id,
      selectedScan ? [selectedScan.id] : []
    )
    const filters = buildQueueFilters(input)
    const serverKey = this.getServerKey()
    const allIssues = bundle.findings.map((finding) =>
      buildQueueIssueItem({
        finding,
        targetId: target.id,
        dispositionsByFinding: bundle.dispositionsByFinding,
        plansByFinding: bundle.plansByFinding,
        attestedSet: bundle.attestedSet,
        redactor: this.redactor,
        serverKey,
      })
    )

    return {
      ok: true,
      data: {
        target: buildQueueTargetDto(target, bindings, this.redactor, serverKey),
        latestScan: scans[0] ? mapScanBrief(scans[0]) : null,
        selectedScanId: selectedScan?.id ?? null,
        recentScans: scans.slice(0, 10).map(mapScanBrief),
        issues: allIssues,
        pendingKeyRotationsCount: countPendingKeyRotations(bundle.findings, bundle.attestedSet),
        fixPrSummary: summarizeFixPrs(bundle.plans),
        filters,
      },
    }
  }

  async getScanDossierData(input: {
    workspaceId: string
    scanExecutionId: string
  }): Promise<DossierOutcome> {
    const scan = await this.repository.findScanById(input.scanExecutionId)
    if (!scan) return { ok: false, status: 404, error: 'scan_not_found' }
    if (scan.workspaceId !== input.workspaceId) {
      return { ok: false, status: 403, error: 'forbidden_workspace' }
    }

    const [target, bundle] = await Promise.all([
      this.repository.findTargetById(scan.targetId),
      this.loadScanDetailsBundle(input.workspaceId, scan.targetId, [scan.id]),
    ])
    const serverKey = this.getServerKey()
    const rerunDiff = await computeDossierRerunDiffFromHub({
      repository: this.repository,
      workspaceId: input.workspaceId,
      scan,
      currentFindings: bundle.findings,
      attestedSet: bundle.attestedSet,
      redactor: this.redactor,
      serverKey,
    })
    if (rerunDiff && rerunDiff.regressedCount > 0) {
      for (const plan of bundle.plans) {
        if (plan.status !== 'failed') {
          plan.status = 'regression_detected'
        }
      }
    }
    const buckets = buildDossierBuckets({
      scan,
      findings: bundle.findings,
      dispositionsByFinding: bundle.dispositionsByFinding,
      plansByFinding: bundle.plansByFinding,
      attestedSet: bundle.attestedSet,
      redactor: this.redactor,
      serverKey,
    })

    return {
      ok: true,
      data: {
        scan: buildDossierScanDto(scan, target, this.redactor, serverKey),
        pendingKeyRotationsCount: countPendingKeyRotations(
          bundle.findings,
          bundle.attestedSet,
          rerunDiff?.rotationRequired ?? []
        ),
        fixPrSummary: summarizeFixPrs(bundle.plans),
        rerunDiff,
        buckets,
      },
    }
  }
}
