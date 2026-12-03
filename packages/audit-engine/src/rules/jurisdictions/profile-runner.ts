import type { CollectedEvidence, ControlStopReason } from '../../collector/types.js'
import type { FindingSeverity, JurisdictionProfile, ScanStopState } from '../../contracts.js'
import { Redactor, type RedactionContext } from '../../redactor/index.js'
import {
  aclClaimsRule,
  assertNoBannedLegalFinalityWording,
  clientSecretRule,
  repoNotAssessedRule,
  spamActRule,
  storageCookieRule,
  trackerPrivacyRule,
  type AuPocFinding,
  type AuPocRule,
  type AuPocRuleContext,
} from '../au-poc/index.js'
import { createSharedRuntimeRules } from '../runtime/index.js'
import { US_CA_ONLY_RULES } from './us-ca-rules.js'
import { US_FEDERAL_RULES } from './us-federal-rules.js'

export interface JurisdictionAuditInput {
  evidence: CollectedEvidence
  jurisdiction: JurisdictionProfile
  targetId: string
  serverKey: string
  privacyPageStatus?: number | null
  repoConnected?: boolean
  rules?: readonly AuPocRule[]
}

export interface JurisdictionAuditResult {
  status: ScanStopState
  jurisdiction: JurisdictionProfile
  composedProfiles: JurisdictionProfile[]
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

export function getComposedProfiles(jurisdiction: JurisdictionProfile): JurisdictionProfile[] {
  if (jurisdiction === 'US-CA') {
    return ['US-Federal', 'US-CA']
  }
  return [jurisdiction]
}

function adaptRuleJurisdiction(rule: AuPocRule, jurisdiction: JurisdictionProfile): AuPocRule {
  if (rule.metadata.jurisdiction === jurisdiction) {
    return rule
  }
  const adaptedMetadata = { ...rule.metadata, jurisdiction }
  return {
    metadata: adaptedMetadata,
    evaluate(context: AuPocRuleContext): AuPocFinding[] {
      return rule.evaluate(context).map((finding) => ({
        ...finding,
        rule: { ...finding.rule, jurisdiction },
      }))
    },
  }
}

export function composeRulesForJurisdiction(
  jurisdiction: JurisdictionProfile
): readonly AuPocRule[] {
  const sharedSecurityRules: AuPocRule[] = [
    adaptRuleJurisdiction(clientSecretRule, jurisdiction),
    adaptRuleJurisdiction(storageCookieRule, jurisdiction),
    ...createSharedRuntimeRules(jurisdiction),
    adaptRuleJurisdiction(repoNotAssessedRule, jurisdiction),
  ]

  if (jurisdiction === 'AU') {
    return [...sharedSecurityRules, trackerPrivacyRule, aclClaimsRule, spamActRule]
  }
  if (jurisdiction === 'US-Federal') {
    return [...sharedSecurityRules, ...US_FEDERAL_RULES]
  }
  return [...sharedSecurityRules, ...US_FEDERAL_RULES, ...US_CA_ONLY_RULES]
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

export function ensureNoRawSecretsInFindings(
  findings: readonly AuPocFinding[],
  redactor: Redactor,
  context: RedactionContext
): AuPocFinding[] {
  return findings.map((finding) => scrubFindingSecrets(finding, redactor, context))
}

function validateAuditInput(input: JurisdictionAuditInput): void {
  if (!input.targetId) {
    throw new Error('runJurisdictionAudit requires a non-empty targetId.')
  }
  if (!input.serverKey) {
    throw new Error('runJurisdictionAudit requires a non-empty serverKey for secret HMAC redaction.')
  }
  if (
    input.jurisdiction !== 'AU' &&
    input.jurisdiction !== 'US-Federal' &&
    input.jurisdiction !== 'US-CA'
  ) {
    throw new Error(`Unsupported jurisdiction profile: "${String(input.jurisdiction)}"`)
  }
}

export function runJurisdictionAudit(input: JurisdictionAuditInput): JurisdictionAuditResult {
  validateAuditInput(input)
  const { evidence, jurisdiction, targetId, serverKey, privacyPageStatus, repoConnected = false } =
    input
  const composedProfiles = getComposedProfiles(jurisdiction)

  if (evidence.status === 'incomplete_blocked_by_control') {
    return {
      status: 'incomplete_blocked_by_control',
      jurisdiction,
      composedProfiles,
      ...(evidence.controlReason ? { controlReason: evidence.controlReason } : {}),
      findings: [],
    }
  }

  if (evidence.status !== 'ok') {
    return {
      status: 'failed_recoverable',
      jurisdiction,
      composedProfiles,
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

  const activeRules = input.rules ?? composeRulesForJurisdiction(jurisdiction)
  const collected: AuPocFinding[] = []
  for (const rule of activeRules) {
    collected.push(...rule.evaluate(ruleContext))
  }

  const scrubbed = ensureNoRawSecretsInFindings(collected, redactor, redactionContext)
  const sorted = [...scrubbed].sort(compareFindingsDeterministically)
  assertNoBannedLegalFinalityWording(sorted)

  return {
    status: 'completed',
    jurisdiction,
    composedProfiles,
    findings: sorted,
  }
}
