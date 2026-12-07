import type { Redactor } from '@gotchaslop/audit-engine/redactor'
import type {
  StoredScanExecutionRecord,
  StoredTargetRecord,
  StoredTargetRepoBindingRecord,
} from '../repositories/audits_hub_repository.js'
import type { DossierPageProps, QueuePageProps, ScanSummaryBriefDto } from '../types.js'
import { extractConnectedRepo, scrubText } from './audits_hub_helpers.js'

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
    predecessorExecutionId: scan.predecessorExecutionId ?? null,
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
