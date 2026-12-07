import type { FindingClassification, FindingSeverity } from '@gotchaslop/audit-engine'
import type { Redactor } from '@gotchaslop/audit-engine/redactor'
import type {
  StoredDispositionRecord,
  StoredFindingRecord,
  StoredRemediationPlanRecord,
  StoredScanExecutionRecord,
  StoredTargetRepoBindingRecord,
} from '../repositories/audits_hub_repository.js'
import type {
  BlockedControlItemDto,
  ClassificationCounts,
  DispositionSummaryDto,
  FixPrSummaryDto,
  ProposedRegressionTestDto,
  RemediationSummaryDto,
  SeverityCounts,
} from '../types.js'

const CLOSED_DISPOSITIONS = new Set(['false_positive', 'not_applicable', 'withdrawn'])

export function emptyClassificationCounts(): ClassificationCounts {
  return { observed_fact: 0, conditional_signal: 0, cannot_determine: 0, not_assessed: 0 }
}

export function emptySeverityCounts(): SeverityCounts {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
}

export function normalizeClassification(raw: string): FindingClassification {
  if (
    raw === 'observed_fact' ||
    raw === 'conditional_signal' ||
    raw === 'cannot_determine' ||
    raw === 'not_assessed'
  ) {
    return raw
  }
  return 'cannot_determine'
}

export function normalizeSeverity(raw: string): FindingSeverity {
  if (raw === 'critical' || raw === 'high' || raw === 'medium' || raw === 'low' || raw === 'info') {
    return raw
  }
  return 'info'
}

export function scrubText(
  redactor: Redactor,
  value: string,
  targetId: string,
  serverKey: string
): string {
  if (!value) return value
  return redactor.redactString(value, { targetId, serverKey }).text
}

export function extractConnectedRepo(
  bindings: readonly StoredTargetRepoBindingRecord[],
  targetId: string
): string | null {
  const match = bindings.find((b) => b.targetId === targetId)
  if (!match) return null
  const prefix = 'github:'
  const raw = match.token.startsWith(prefix) ? match.token.slice(prefix.length) : match.token
  const atIdx = raw.indexOf('@')
  return atIdx > 0 ? raw.slice(0, atIdx) : raw
}

export function serializeDispositionDto(
  row: StoredDispositionRecord,
  redactor: Redactor,
  targetId: string,
  serverKey: string
): DispositionSummaryDto {
  return {
    id: row.id,
    disposition: row.disposition,
    rationale: scrubText(redactor, row.note ?? '', targetId, serverKey),
    actorUserId: row.actorUserId,
    createdAt: row.createdAt,
  }
}

export function sanitizePrUrl(rawUrl: string | null | undefined): string | null {
  if (!rawUrl || typeof rawUrl !== 'string') return null
  try {
    const parsed = new URL(rawUrl)
    if (parsed.protocol === 'https:') return rawUrl
    if (parsed.protocol === 'http:' && process.env.NODE_ENV !== 'production') return rawUrl
    return null
  } catch {
    return null
  }
}

function maybeScrub(
  value: string,
  scrub?: { redactor: Redactor; targetId: string; serverKey: string }
): string {
  return scrub ? scrubText(scrub.redactor, value, scrub.targetId, scrub.serverKey) : value
}

function toProposedTestDto(
  entry: unknown,
  scrub?: { redactor: Redactor; targetId: string; serverKey: string }
): ProposedRegressionTestDto | null {
  if (!entry || typeof entry !== 'object') return null
  const rec = entry as Record<string, unknown>
  if (typeof rec.path !== 'string' || !rec.path) return null
  const rawDesc = typeof rec.description === 'string' ? rec.description : ''
  const rawContent = typeof rec.content === 'string' ? rec.content : ''
  return {
    path: rec.path,
    runner: typeof rec.runner === 'string' ? rec.runner : 'node_test',
    description: maybeScrub(rawDesc, scrub),
    content: maybeScrub(rawContent, scrub),
  }
}

function parseProposedTestsDto(
  raw: unknown,
  scrub?: { redactor: Redactor; targetId: string; serverKey: string }
): ProposedRegressionTestDto[] {
  let list: unknown = raw
  if (typeof raw === 'string' && raw.trim().length > 0) {
    try {
      list = JSON.parse(raw) as unknown
    } catch {
      return []
    }
  }
  if (!Array.isArray(list)) return []
  return list
    .map((entry) => toProposedTestDto(entry, scrub))
    .filter((item): item is ProposedRegressionTestDto => item !== null)
}

export function serializeRemediationDto(
  row: StoredRemediationPlanRecord | undefined,
  scrub?: { redactor: Redactor; targetId: string; serverKey: string }
): RemediationSummaryDto | null {
  if (!row) return null
  const rawPrompt = row.builderPrompt ?? ''
  const builderPrompt = scrub
    ? scrubText(scrub.redactor, rawPrompt, scrub.targetId, scrub.serverKey)
    : rawPrompt
  return {
    id: row.id,
    status: row.status,
    confidenceLevel: row.confidenceLevel,
    regressionRiskTier: row.regressionRiskTier,
    prUrl: sanitizePrUrl(row.prUrl),
    prNumber: row.prNumber ?? null,
    branchName: row.branchName ?? null,
    builderPrompt,
    proposedTests: parseProposedTestsDto(row.proposedTests, scrub),
  }
}

export function isFindingOpen(latestDisposition: DispositionSummaryDto | null): boolean {
  if (!latestDisposition) return true
  return !CLOSED_DISPOSITIONS.has(latestDisposition.disposition)
}

function asString(value: unknown, fallback: string): string {
  return typeof value === 'string' ? value : fallback
}

function collectFingerprintsFromFinding(finding: StoredFindingRecord): string[] {
  const fingerprints = new Set<string>()
  if (finding.secretFingerprintHmac) {
    fingerprints.add(finding.secretFingerprintHmac)
  }
  const rawList = finding.redactedEvidence?.secretFingerprints
  if (!Array.isArray(rawList)) return [...fingerprints]
  for (const fp of rawList) {
    if (typeof fp === 'string' && fp.length > 0) fingerprints.add(fp)
  }
  return [...fingerprints]
}

function extractRuleMeta(ev: Record<string, unknown>) {
  const ruleObj = (typeof ev.rule === 'object' && ev.rule !== null ? ev.rule : {}) as Record<
    string,
    unknown
  >
  const exclusions = Array.isArray(ruleObj.exclusions)
    ? ruleObj.exclusions.filter((x): x is string => typeof x === 'string')
    : []
  return {
    sourceCitation: asString(ruleObj.sourceCitation, 'GotchaSlop Audit Rule'),
    sourceEffectiveDate: asString(ruleObj.sourceEffectiveDate, ''),
    jurisdiction: asString(ruleObj.jurisdiction, 'AU'),
    evidenceBoundary: asString(
      ruleObj.evidenceBoundary,
      'Redacted runtime and/or repository evidence.'
    ),
    exclusions,
  }
}

export function extractEvidenceDetails(
  finding: StoredFindingRecord,
  redactor: Redactor,
  targetId: string,
  serverKey: string
) {
  const ev = finding.redactedEvidence ?? {}
  const ruleMeta = extractRuleMeta(ev)
  const rawSnippet = asString(ev.evidenceSnippet, '')
  const rawLocation = typeof ev.location === 'string' ? ev.location : null
  return {
    title: scrubText(redactor, finding.title, targetId, serverKey),
    summary: scrubText(redactor, finding.summary, targetId, serverKey),
    evidenceSnippet: scrubText(redactor, rawSnippet, targetId, serverKey),
    location: rawLocation ? scrubText(redactor, rawLocation, targetId, serverKey) : null,
    confidenceLevel: asString(ev.confidenceLevel, 'medium_heuristic'),
    regressionRiskTier: asString(ev.regressionRiskTier, 'medium_assisted'),
    sourceCitation: ruleMeta.sourceCitation,
    sourceEffectiveDate: ruleMeta.sourceEffectiveDate,
    jurisdiction: ruleMeta.jurisdiction,
    evidenceBoundary: scrubText(redactor, ruleMeta.evidenceBoundary, targetId, serverKey),
    exclusions: ruleMeta.exclusions.map((item) => scrubText(redactor, item, targetId, serverKey)),
    fingerprints: collectFingerprintsFromFinding(finding),
  }
}

function addFingerprintsFromSource(
  target: Set<string>,
  source: {
    secretFingerprintHmac?: string | null
    secretFingerprints?: readonly string[]
  }
) {
  if (typeof source.secretFingerprintHmac === 'string' && source.secretFingerprintHmac.length > 0) {
    target.add(source.secretFingerprintHmac)
  }
  for (const fp of source.secretFingerprints ?? []) {
    if (typeof fp === 'string' && fp.length > 0) target.add(fp)
  }
}

export function countPendingKeyRotations(
  findings: readonly StoredFindingRecord[],
  attestedFingerprints: ReadonlySet<string>,
  extraRotationItems: readonly {
    secretFingerprintHmac?: string | null
    secretFingerprints?: readonly string[]
  }[] = []
): number {
  const uniqueSecrets = new Set<string>()
  for (const finding of findings) {
    for (const fp of collectFingerprintsFromFinding(finding)) {
      uniqueSecrets.add(fp)
    }
  }
  for (const item of extraRotationItems) {
    addFingerprintsFromSource(uniqueSecrets, item)
  }
  let pending = 0
  for (const fp of uniqueSecrets) {
    if (!attestedFingerprints.has(fp)) pending += 1
  }
  return pending
}

export function summarizeFixPrs(plans: readonly StoredRemediationPlanRecord[]): FixPrSummaryDto {
  let draftCount = 0
  let readyCount = 0
  let prOpenedCount = 0
  let mergedCount = 0
  let latestPrUrl: string | null = null
  for (const plan of plans) {
    if (plan.status === 'draft' || plan.status === 'draft_pr_opened') draftCount += 1
    else if (plan.status === 'ready' || plan.status === 'planned') readyCount += 1
    else if (plan.status === 'pr_opened') prOpenedCount += 1
    else if (plan.status === 'merged') mergedCount += 1
    if (!latestPrUrl) {
      const safeUrl = sanitizePrUrl(plan.prUrl)
      if (safeUrl) latestPrUrl = safeUrl
    }
  }
  return {
    totalPlans: plans.length,
    draftCount,
    readyCount,
    prOpenedCount,
    mergedCount,
    latestPrUrl,
  }
}

export function buildBlockedControlItems(scan: StoredScanExecutionRecord): BlockedControlItemDto[] {
  if (scan.status !== 'incomplete_blocked_by_control') {
    return []
  }
  const rawReason = scan.summary?.controlReason
  const controlReason =
    typeof rawReason === 'string' && rawReason.length > 0 ? rawReason : 'access_control'
  return [
    {
      id: `blocked-${scan.id}`,
      controlReason,
      title: `Browser check paused by site protection (${controlReason})`,
      summary:
        'Your app or hosting firewall stopped our automated browser check before all pages could be inspected. Unchecked areas are not marked clear.',
      guidance:
        'Connect your GitHub repository for read-only code checks or run against a pre-authorized staging preview URL without bot challenges.',
    },
  ]
}
