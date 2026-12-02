import type { CollectedEvidence, ControlStopReason } from '../collector/types.js'
import type { FindingSeverity, ScanStopState } from '../contracts.js'
import { Redactor, type RedactionContext } from '../redactor/index.js'
import {
  AU_POC_RULES,
  assertNoBannedLegalFinalityWording,
  type AuPocFinding,
  type AuPocRule,
  type AuPocRuleContext,
} from '../rules/au-poc/index.js'

export interface AuPocRunInput {
  evidence: CollectedEvidence
  targetId: string
  serverKey: string
  privacyPageStatus?: number | null
  repoConnected?: boolean
  rules?: readonly AuPocRule[]
}

export interface AuPocRunResult {
  status: ScanStopState
  jurisdiction: 'AU'
  controlReason?: ControlStopReason
  errorMessage?: string
  findings: AuPocFinding[]
}

const SEVERITY_RANK: Record<FindingSeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
}

function compareFindingsDeterministically(a: AuPocFinding, b: AuPocFinding): number {
  const rankDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]
  if (rankDiff !== 0) return rankDiff
  const ruleDiff = a.rule.id.localeCompare(b.rule.id)
  if (ruleDiff !== 0) return ruleDiff
  const titleDiff = a.title.localeCompare(b.title)
  if (titleDiff !== 0) return titleDiff
  return a.id.localeCompare(b.id)
}

function scrubFindingSecrets(
  finding: AuPocFinding,
  redactor: Redactor,
  context: RedactionContext
): AuPocFinding {
  const titleRes = redactor.redactString(finding.title, context)
  const summaryRes = redactor.redactString(finding.summary, context)
  const snippetRes = redactor.redactString(finding.evidenceSnippet, context)
  const evidenceRes = redactor.redactPayload(finding.redactedEvidence, context)
  const locationRes =
    typeof finding.location === 'string'
      ? redactor.redactString(finding.location, context)
      : undefined

  const discoveredFingerprints = [
    ...titleRes.matches,
    ...summaryRes.matches,
    ...snippetRes.matches,
    ...evidenceRes.matches,
    ...(locationRes ? locationRes.matches : []),
  ].map((m) => m.fingerprintHmac)

  const mergedFingerprints = Array.from(
    new Set(
      [
        ...(finding.secretFingerprints ?? []),
        ...(finding.secretFingerprintHmac ? [finding.secretFingerprintHmac] : []),
        ...discoveredFingerprints,
      ].filter(Boolean)
    )
  ).sort((a, b) => a.localeCompare(b))

  return {
    ...finding,
    title: titleRes.text,
    summary: summaryRes.text,
    evidenceSnippet: snippetRes.text,
    ...(locationRes !== undefined ? { location: locationRes.text } : {}),
    ...(mergedFingerprints.length > 0 ? { secretFingerprints: mergedFingerprints } : {}),
    redactedEvidence: evidenceRes.data,
    secretFingerprintHmac: mergedFingerprints[0] ?? null,
  }
}

function ensureNoRawSecretsInFindings(
  findings: AuPocFinding[],
  redactor: Redactor,
  context: RedactionContext
): AuPocFinding[] {
  return findings.map((finding) => scrubFindingSecrets(finding, redactor, context))
}

export function runAuPocAudit(input: AuPocRunInput): AuPocRunResult {
  const { evidence, targetId, serverKey, privacyPageStatus, repoConnected = false } = input
  if (!targetId) {
    throw new Error('runAuPocAudit requires a non-empty targetId.')
  }
  if (!serverKey) {
    throw new Error('runAuPocAudit requires a non-empty serverKey for secret HMAC redaction.')
  }

  if (evidence.status === 'incomplete_blocked_by_control') {
    return {
      status: 'incomplete_blocked_by_control',
      jurisdiction: 'AU',
      ...(evidence.controlReason ? { controlReason: evidence.controlReason } : {}),
      findings: [],
    }
  }

  if (evidence.status !== 'ok') {
    return {
      status: 'failed_recoverable',
      jurisdiction: 'AU',
      errorMessage: evidence.errorMessage ?? `Collector ended with status "${evidence.status}"`,
      findings: [],
    }
  }

  const redactor = new Redactor()
  const redactionContext: RedactionContext = { targetId, serverKey }
  const ruleContext: AuPocRuleContext = {
    evidence,
    redactionContext,
    privacyPageStatus,
    repoConnected,
    redactor,
  }

  const activeRules = input.rules ?? AU_POC_RULES
  const collected: AuPocFinding[] = []
  for (const rule of activeRules) {
    collected.push(...rule.evaluate(ruleContext))
  }

  const scrubbed = ensureNoRawSecretsInFindings(collected, redactor, redactionContext)
  const sorted = [...scrubbed].sort(compareFindingsDeterministically)
  assertNoBannedLegalFinalityWording(sorted)

  return {
    status: 'completed',
    jurisdiction: 'AU',
    findings: sorted,
  }
}
