import { createHash } from 'node:crypto'
import type {
  ConfidenceLevel,
  FindingClassification,
  FindingSeverity,
  RegressionRiskTier,
  RuleMetadata,
} from '../../contracts.js'
import { maskSecret, Redactor, type RedactionContext } from '../../redactor/index.js'
import type { AuPocFinding } from './types.js'

const EMAIL_REDACTOR = new Redactor([
  {
    kind: 'email_address',
    pattern: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,
  },
])

export function createDeterministicFindingId(ruleId: string, discriminator: string): string {
  const digest = createHash('sha256').update(`${ruleId}:${discriminator}`).digest('hex')
  return `${ruleId}:${digest.slice(0, 16)}`
}

export function extractLineWindow(text: string, index: number, maxWindow = 2048): string {
  const lineStart = Math.max(0, text.lastIndexOf('\n', index) + 1)
  const rawEnd = text.indexOf('\n', index)
  const lineEnd = rawEnd === -1 ? text.length : rawEnd
  const line = text.slice(lineStart, lineEnd).trim()
  if (line.length <= maxWindow) return line
  const relIdx = Math.max(0, index - lineStart)
  const sliceStart = Math.max(0, relIdx - Math.floor(maxWindow / 3))
  const sliceEnd = Math.min(line.length, sliceStart + maxWindow)
  return line.slice(sliceStart, sliceEnd)
}

export function truncateRedactedText(text: string, maxLen = 240): string {
  if (text.length <= maxLen) return text
  return `${text.slice(0, maxLen - 3)}...`
}

export interface BuildFindingParams {
  rule: RuleMetadata
  classification: FindingClassification
  severity: FindingSeverity
  title: string
  summary: string
  rawSnippet: string
  rawEvidence: Record<string, unknown>
  location?: string
  confidenceLevel: ConfidenceLevel
  regressionRiskTier: RegressionRiskTier
  redactor: Redactor
  redactionContext: RedactionContext
  redactEmails?: boolean
  extraSecretLiterals?: readonly string[]
  extraFingerprints?: readonly string[]
}

function scrubLiteralsInString(input: string, literals: readonly string[]): string {
  let out = input
  for (const literal of literals) {
    if (literal && out.includes(literal)) {
      out = out.split(literal).join(maskSecret(literal))
    }
  }
  return out
}

function scrubLiteralsDeep(value: unknown, literals: readonly string[]): unknown {
  if (literals.length === 0) return value
  if (typeof value === 'string') return scrubLiteralsInString(value, literals)
  if (Array.isArray(value)) return value.map((item) => scrubLiteralsDeep(item, literals))
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = scrubLiteralsDeep(v, literals)
    }
    return out
  }
  return value
}

function redactText(
  input: string,
  redactor: Redactor,
  redactionContext: RedactionContext,
  options: { redactEmails: boolean; extraSecretLiterals: readonly string[] }
): { text: string; fingerprints: string[] } {
  const first = redactor.redactString(input, redactionContext)
  const second = options.redactEmails
    ? EMAIL_REDACTOR.redactString(first.text, redactionContext)
    : { text: first.text, matches: [] }
  const scrubbed = scrubLiteralsInString(second.text, options.extraSecretLiterals)
  return {
    text: scrubbed,
    fingerprints: [
      ...first.matches.map((m) => m.fingerprintHmac),
      ...second.matches.map((m) => m.fingerprintHmac),
    ],
  }
}

function redactEvidenceRecord(
  rawEvidence: Record<string, unknown>,
  redactor: Redactor,
  redactionContext: RedactionContext,
  options: { redactEmails: boolean; extraSecretLiterals: readonly string[] }
): { data: Record<string, unknown>; fingerprints: string[] } {
  const first = redactor.redactPayload(rawEvidence, redactionContext)
  const second = options.redactEmails
    ? EMAIL_REDACTOR.redactPayload(first.data, redactionContext)
    : { data: first.data, matches: [] }
  const scrubbed = scrubLiteralsDeep(second.data, options.extraSecretLiterals) as Record<
    string,
    unknown
  >
  return {
    data: scrubbed,
    fingerprints: [
      ...first.matches.map((m) => m.fingerprintHmac),
      ...second.matches.map((m) => m.fingerprintHmac),
    ],
  }
}

function mergeFingerprints(...groups: ReadonlyArray<readonly string[] | undefined>): string[] {
  const unique = new Set<string>()
  for (const group of groups) {
    if (!group) continue
    for (const fp of group) {
      if (fp) unique.add(fp)
    }
  }
  return Array.from(unique).sort((a, b) => a.localeCompare(b))
}

export function buildRedactedFinding(params: BuildFindingParams): AuPocFinding {
  const { redactor, redactionContext } = params
  const textOptions = {
    redactEmails: params.redactEmails ?? false,
    extraSecretLiterals: params.extraSecretLiterals ?? [],
  }

  const snippetResult = redactText(params.rawSnippet, redactor, redactionContext, textOptions)
  const locationResult = params.location
    ? redactText(params.location, redactor, redactionContext, textOptions)
    : undefined
  const payloadResult = redactEvidenceRecord(
    params.rawEvidence,
    redactor,
    redactionContext,
    textOptions
  )

  const fingerprints = mergeFingerprints(
    snippetResult.fingerprints,
    locationResult?.fingerprints,
    payloadResult.fingerprints,
    params.extraFingerprints
  )

  const id = createDeterministicFindingId(
    params.rule.id,
    `${locationResult?.text ?? ''}|${params.title}|${snippetResult.text}`
  )

  return {
    id,
    rule: params.rule,
    classification: params.classification,
    severity: params.severity,
    title: params.title,
    summary: params.summary,
    evidenceSnippet: snippetResult.text,
    ...(locationResult?.text ? { location: locationResult.text } : {}),
    confidenceLevel: params.confidenceLevel,
    regressionRiskTier: params.regressionRiskTier,
    ...(fingerprints.length > 0 ? { secretFingerprints: fingerprints } : {}),
    redactedEvidence: payloadResult.data,
    secretFingerprintHmac: fingerprints[0] ?? null,
  }
}
