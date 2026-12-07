import type { Redactor } from '@gotchaslop/audit-engine/redactor'
import type {
  StoredDispositionRecord,
  StoredFindingRecord,
  StoredRemediationPlanRecord,
  StoredScanExecutionRecord,
  StoredTargetRecord,
} from '../repositories/audits_hub_repository.js'
import type {
  DossierBucketsDto,
  DossierFindingItemDto,
  HubTargetSummaryDto,
  QueueIssueItemDto,
  ScanSummaryBriefDto,
} from '../types.js'
import {
  buildBlockedControlItems,
  countPendingKeyRotations,
  emptyClassificationCounts,
  emptySeverityCounts,
  extractConnectedRepo,
  extractEvidenceDetails,
  isFindingOpen,
  normalizeClassification,
  normalizeSeverity,
  scrubText,
  serializeDispositionDto,
  serializeRemediationDto,
  summarizeFixPrs,
} from './audits_hub_helpers.js'
import type { StoredTargetRepoBindingRecord } from '../repositories/audits_hub_repository.js'
import type { DossierPageProps, QueuePageProps } from '../types.js'

export function buildQueueFilters(input: {
  classification?: string
  severity?: string
  dispositionStatus?: string
}) {
  return {
    classification: input.classification ?? 'all',
    severity: input.severity ?? 'all',
    dispositionStatus: input.dispositionStatus ?? 'all',
  }
}

export function buildQueueTargetDto(
  target: StoredTargetRecord,
  bindings: readonly StoredTargetRepoBindingRecord[],
  redactor: Redactor,
  serverKey: string
): QueuePageProps['target'] {
  const safeUrl = scrubText(redactor, target.url, target.id, serverKey)
  const safeLabel = scrubText(redactor, target.demoSlug ?? target.url, target.id, serverKey)
  return {
    id: target.id,
    label: safeLabel,
    url: safeUrl,
    kind: target.kind,
    verificationStatus: target.verificationStatus,
    demoSlug: target.demoSlug,
    connectedRepo: extractConnectedRepo(bindings, target.id),
  }
}

export function buildDossierScanDto(
  scan: StoredScanExecutionRecord,
  target: StoredTargetRecord | null,
  redactor: Redactor,
  serverKey: string
): DossierPageProps['scan'] {
  const summary = scan.summary ?? {}
  const composedProfiles = Array.isArray(summary.composedProfiles)
    ? summary.composedProfiles.filter((x): x is string => typeof x === 'string')
    : [scan.jurisdiction]
  const rawLabel = target?.demoSlug ?? target?.url ?? scan.targetId
  const rawUrl = target?.url ?? ''
  return {
    id: scan.id,
    targetId: scan.targetId,
    targetLabel: scrubText(redactor, rawLabel, scan.targetId, serverKey),
    targetUrl: scrubText(redactor, rawUrl, scan.targetId, serverKey),
    status: scan.status,
    jurisdiction: scan.jurisdiction,
    composedProfiles,
    controlReason: typeof summary.controlReason === 'string' ? summary.controlReason : null,
    privacyPageStatus:
      typeof summary.privacyPageStatus === 'number' ? summary.privacyPageStatus : null,
    startedAt: scan.startedAt,
    completedAt: scan.completedAt,
    createdAt: scan.createdAt,
  }
}

export function mapScanBrief(scan: StoredScanExecutionRecord): ScanSummaryBriefDto {
  return {
    id: scan.id,
    status: scan.status,
    jurisdiction: scan.jurisdiction,
    completedAt: scan.completedAt,
    createdAt: scan.createdAt,
  }
}

export function groupByFindingId<T extends { findingId: string }>(
  rows: readonly T[]
): Map<string, T[]> {
  const grouped = new Map<string, T[]>()
  for (const row of rows) {
    const bucket = grouped.get(row.findingId) ?? []
    bucket.push(row)
    grouped.set(row.findingId, bucket)
  }
  return grouped
}

export function matchesQueueFilters(
  item: QueueIssueItemDto,
  filters: { classification: string; severity: string; dispositionStatus: string }
): boolean {
  if (
    filters.classification &&
    filters.classification !== 'all' &&
    item.classification !== filters.classification
  ) {
    return false
  }
  if (filters.severity && filters.severity !== 'all' && item.severity !== filters.severity) {
    return false
  }
  if (filters.dispositionStatus && filters.dispositionStatus !== 'all') {
    const current = item.latestDisposition?.disposition ?? 'open'
    if (current !== filters.dispositionStatus) return false
  }
  return true
}

export function buildTargetSummary(params: {
  target: StoredTargetRecord
  connectedRepo: string | null
  lastScan: StoredScanExecutionRecord | null
  targetFindings: StoredFindingRecord[]
  targetPlans: StoredRemediationPlanRecord[]
  dispositionsByFinding: Map<string, StoredDispositionRecord[]>
  attestedSet: Set<string>
  redactor: Redactor
  serverKey: string
}): HubTargetSummaryDto {
  const byClass = emptyClassificationCounts()
  const bySev = emptySeverityCounts()
  let openIssueCount = 0
  for (const finding of params.targetFindings) {
    const latestRow = params.dispositionsByFinding.get(finding.id)?.[0]
    const latestDto = latestRow
      ? serializeDispositionDto(latestRow, params.redactor, params.target.id, params.serverKey)
      : null
    if (!isFindingOpen(latestDto)) continue
    openIssueCount += 1
    byClass[normalizeClassification(finding.classification)] += 1
    bySev[normalizeSeverity(finding.severity)] += 1
  }
  return {
    id: params.target.id,
    label: scrubText(
      params.redactor,
      params.target.demoSlug ?? params.target.url,
      params.target.id,
      params.serverKey
    ),
    url: scrubText(params.redactor, params.target.url, params.target.id, params.serverKey),
    kind: params.target.kind,
    verificationStatus: params.target.verificationStatus,
    connectedRepo: params.connectedRepo,
    openIssueCount,
    openCountsByClassification: byClass,
    openCountsBySeverity: bySev,
    fixPrSummary: summarizeFixPrs(params.targetPlans),
    pendingKeyRotationsCount: countPendingKeyRotations(params.targetFindings, params.attestedSet),
    lastScan: params.lastScan ? mapScanBrief(params.lastScan) : null,
  }
}

export function buildQueueIssueItem(params: {
  finding: StoredFindingRecord
  targetId: string
  dispositionsByFinding: Map<string, StoredDispositionRecord[]>
  plansByFinding: Map<string, StoredRemediationPlanRecord>
  attestedSet: Set<string>
  redactor: Redactor
  serverKey: string
}): QueueIssueItemDto {
  const details = extractEvidenceDetails(
    params.finding,
    params.redactor,
    params.targetId,
    params.serverKey
  )
  const latestRow = params.dispositionsByFinding.get(params.finding.id)?.[0]
  const latestDisposition = latestRow
    ? serializeDispositionDto(latestRow, params.redactor, params.targetId, params.serverKey)
    : null
  const rotationAttested =
    details.fingerprints.length > 0 &&
    details.fingerprints.every((fp) => params.attestedSet.has(fp))
  return {
    id: params.finding.id,
    scanExecutionId: params.finding.scanExecutionId,
    ruleId: params.finding.ruleId,
    ruleVersion: params.finding.ruleVersion,
    classification: normalizeClassification(params.finding.classification),
    severity: normalizeSeverity(params.finding.severity),
    title: details.title,
    summary: details.summary,
    evidenceSnippet: details.evidenceSnippet,
    location: details.location,
    secretFingerprintHmac: params.finding.secretFingerprintHmac,
    rotationAttested,
    latestDisposition,
    remediationPlan: serializeRemediationDto(params.plansByFinding.get(params.finding.id)),
    createdAt: params.finding.createdAt,
  }
}

export function buildDossierFindingItem(params: {
  finding: StoredFindingRecord
  targetId: string
  dispositionsByFinding: Map<string, StoredDispositionRecord[]>
  plansByFinding: Map<string, StoredRemediationPlanRecord>
  attestedSet: Set<string>
  redactor: Redactor
  serverKey: string
}): DossierFindingItemDto {
  const details = extractEvidenceDetails(
    params.finding,
    params.redactor,
    params.targetId,
    params.serverKey
  )
  const dispositions = (params.dispositionsByFinding.get(params.finding.id) ?? []).map((row) =>
    serializeDispositionDto(row, params.redactor, params.targetId, params.serverKey)
  )
  const rotationAttested =
    details.fingerprints.length > 0 &&
    details.fingerprints.every((fp) => params.attestedSet.has(fp))
  return {
    id: params.finding.id,
    ruleId: params.finding.ruleId,
    ruleVersion: params.finding.ruleVersion,
    classification: normalizeClassification(params.finding.classification),
    severity: normalizeSeverity(params.finding.severity),
    title: details.title,
    summary: details.summary,
    evidenceSnippet: details.evidenceSnippet,
    location: details.location,
    confidenceLevel: details.confidenceLevel,
    regressionRiskTier: details.regressionRiskTier,
    sourceCitation: details.sourceCitation,
    sourceEffectiveDate: details.sourceEffectiveDate,
    jurisdiction: details.jurisdiction,
    evidenceBoundary: details.evidenceBoundary,
    exclusions: details.exclusions,
    secretFingerprintHmac: params.finding.secretFingerprintHmac,
    rotationAttested,
    dispositions,
    latestDisposition: dispositions[0] ?? null,
    remediationPlan: serializeRemediationDto(params.plansByFinding.get(params.finding.id)),
    createdAt: params.finding.createdAt,
  }
}

export function buildDossierBuckets(params: {
  scan: StoredScanExecutionRecord
  findings: readonly StoredFindingRecord[]
  dispositionsByFinding: Map<string, StoredDispositionRecord[]>
  plansByFinding: Map<string, StoredRemediationPlanRecord>
  attestedSet: Set<string>
  redactor: Redactor
  serverKey: string
}): DossierBucketsDto {
  const buckets: DossierBucketsDto = {
    observed_facts: [],
    conditional_signals: [],
    cannot_determine: [],
    not_assessed: [],
    blocked_by_target_control: buildBlockedControlItems(params.scan),
  }

  for (const finding of params.findings) {
    const item = buildDossierFindingItem({
      finding,
      targetId: params.scan.targetId,
      dispositionsByFinding: params.dispositionsByFinding,
      plansByFinding: params.plansByFinding,
      attestedSet: params.attestedSet,
      redactor: params.redactor,
      serverKey: params.serverKey,
    })
    if (item.classification === 'observed_fact') buckets.observed_facts.push(item)
    else if (item.classification === 'conditional_signal') buckets.conditional_signals.push(item)
    else if (item.classification === 'cannot_determine') buckets.cannot_determine.push(item)
    else buckets.not_assessed.push(item)
  }

  return buckets
}
