import type { AuditFinding, ConfidenceLevel, RegressionRiskTier } from '../../contracts.js'
import type { PlatformDetectionResult } from '../../repo-analyzer/types.js'
import {
  AUTHORITATIVE_RULE_PROFILES,
  type RuleScoringDefaults,
} from '../../rule-scoring-defaults.js'
import type { BuilderPlatformTarget, RemediationContextInput } from '../types.js'

export type RuleScoringProfile = RuleScoringDefaults

const PLATFORM_ALIAS_MAP = new Map<string, BuilderPlatformTarget>([
  ['lovable', 'lovable'],
  ['bolt', 'bolt'],
  ['bolt.new', 'bolt'],
  ['v0', 'v0'],
  ['replit', 'replit'],
  ['cursor', 'cursor'],
  ['generic', 'generic'],
  ['unknown', 'generic'],
])

export function normalizeBuilderPlatform(
  input?: BuilderPlatformTarget | PlatformDetectionResult | string | null
): BuilderPlatformTarget {
  if (!input) return 'generic'
  if (typeof input === 'string') {
    const key = input.trim().toLowerCase()
    return PLATFORM_ALIAS_MAP.get(key) ?? 'generic'
  }
  if (typeof input === 'object' && typeof input.builder === 'string') {
    const key = input.builder.trim().toLowerCase()
    return PLATFORM_ALIAS_MAP.get(key) ?? 'generic'
  }
  return 'generic'
}

export function resolveCiWorkflowsFlag(context?: RemediationContextInput): boolean | undefined {
  if (!context) return undefined
  if (typeof context.hasCiWorkflows === 'boolean') return context.hasCiWorkflows
  if (context.platform && typeof context.platform === 'object') {
    return context.platform.hasCiWorkflows
  }
  return undefined
}

const HIGH_RISK_REWRITE_RE =
  /\b(?:rls|row[-_ ]level[-_ ]security|firestore\.rules|auth|session|jwt|oauth|webhook|constructevent)\b/i
const SECRET_RULE_RE = /\b(?:secret|credential|api[-_ ]?key|tracked[-_ ]env)\b/i
const STORAGE_KEY_ROTATION_RE =
  /(?:\b(?:secret_in_storage|jwt_in_storage|service_role)\b|\b(?:sk_live|sk_test|whsec_))/i

function resolveStorageRotationFlag(finding: AuditFinding): boolean {
  if ((finding.secretFingerprints?.length ?? 0) === 0) return false
  return STORAGE_KEY_ROTATION_RE.test(finding.evidenceSnippet)
}

function resolveRuntimeHeadersProfile(finding: AuditFinding): RuleScoringProfile {
  const isCorsWildcard = /access-control-allow-origin:\s*\*/i.test(finding.evidenceSnippet)
  return {
    confidenceLevel: 'high_deterministic_ast',
    regressionRiskTier: isCorsWildcard ? 'medium_assisted' : 'low_deterministic',
    requiresKeyRotation: false,
    rationale: isCorsWildcard
      ? 'Permissive wildcard CORS with credentials was observed deterministically; narrowing allowed origins should be verified with legitimate frontend origins.'
      : 'Missing defensive HTTP response headers (nosniff / Referrer-Policy / HSTS) are deterministic and iframe-safe.',
  }
}

export function resolveRuleScoringProfile(finding: AuditFinding): RuleScoringProfile {
  const ruleId = finding.rule.id
  if (ruleId === 'runtime-sec-http-headers-cors') {
    return resolveRuntimeHeadersProfile(finding)
  }

  const staticProfile = AUTHORITATIVE_RULE_PROFILES.get(ruleId)
  if (staticProfile) {
    if (ruleId === 'au-sec-storage-cookie-hygiene') {
      const needsRotation = resolveStorageRotationFlag(finding)
      return {
        ...staticProfile,
        requiresKeyRotation: needsRotation,
        rationale: needsRotation
          ? `${staticProfile.rationale} Sensitive token or secret material was detected, requiring mandatory key/session rotation before considering resolved.`
          : staticProfile.rationale,
      }
    }
    return staticProfile
  }

  return buildFallbackProfile(finding)
}

function buildFallbackProfile(finding: AuditFinding): RuleScoringProfile {
  const combined = `${finding.rule.id} ${finding.title} ${finding.location ?? ''}`
  const isUnknownState =
    finding.classification === 'cannot_determine' || finding.classification === 'not_assessed'
  const isHighRiskRewrite = HIGH_RISK_REWRITE_RE.test(combined)
  const hasSecretFingerprints = (finding.secretFingerprints?.length ?? 0) > 0
  const requiresKeyRotation = hasSecretFingerprints || SECRET_RULE_RE.test(combined)

  const confidenceLevel: ConfidenceLevel = isUnknownState
    ? 'low_contextual'
    : finding.classification === 'conditional_signal' &&
        finding.confidenceLevel === 'high_deterministic_ast'
      ? 'medium_heuristic'
      : finding.confidenceLevel

  const regressionRiskTier: RegressionRiskTier =
    isUnknownState || isHighRiskRewrite ? 'high_draft_manual' : finding.regressionRiskTier

  const rotationNote = requiresKeyRotation
    ? ' Mandatory key rotation is required before considering exposed credentials resolved.'
    : ''

  return {
    confidenceLevel,
    regressionRiskTier,
    requiresKeyRotation,
    rationale: `Scored from classification "${finding.classification}" and rule "${finding.rule.id}" (${confidenceLevel}, ${regressionRiskTier}).${rotationNote}`,
  }
}
