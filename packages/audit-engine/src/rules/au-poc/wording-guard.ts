import type { AuditFinding } from '../../contracts.js'

export const BANNED_LEGAL_FINALITY_PATTERNS: readonly RegExp[] = [
  /\billegal\b/i,
  /\bunlawful\b/i,
  /\bnon[- ]?compliant\b/i,
  /\bcompliant\b/i,
  /\bcertified\b/i,
  /\bviolates the act\b/i,
  /\bbreaches the law\b/i,
  /\bguaranteed legal\b/i,
]

export interface WordingViolation {
  findingId: string
  ruleId: string
  field: 'title' | 'summary' | 'evidenceBoundary' | 'sourceCitation' | 'exclusions'
  matchedText: string
  pattern: string
}

function checkField(
  findingId: string,
  ruleId: string,
  field: WordingViolation['field'],
  value: string
): WordingViolation | null {
  for (const pattern of BANNED_LEGAL_FINALITY_PATTERNS) {
    const match = pattern.exec(value)
    if (match) {
      return {
        findingId,
        ruleId,
        field,
        matchedText: match[0],
        pattern: pattern.source,
      }
    }
  }
  return null
}

export function findBannedLegalFinalityWording(
  findings: readonly Pick<AuditFinding, 'id' | 'title' | 'summary' | 'rule'>[]
): WordingViolation[] {
  const violations: WordingViolation[] = []
  for (const finding of findings) {
    const fields: Array<[WordingViolation['field'], string]> = [
      ['title', finding.title],
      ['summary', finding.summary],
      ['evidenceBoundary', finding.rule.evidenceBoundary],
    ]
    if (typeof finding.rule.sourceCitation === 'string') {
      fields.push(['sourceCitation', finding.rule.sourceCitation])
    }
    if (Array.isArray(finding.rule.exclusions)) {
      for (const exclusion of finding.rule.exclusions) {
        fields.push(['exclusions', exclusion])
      }
    }
    for (const [field, text] of fields) {
      const violation = checkField(finding.id, finding.rule.id, field, text)
      if (violation) {
        violations.push(violation)
      }
    }
  }
  return violations
}

export function assertNoBannedLegalFinalityWording(
  findings: readonly Pick<AuditFinding, 'id' | 'title' | 'summary' | 'rule'>[]
): void {
  const violations = findBannedLegalFinalityWording(findings)
  const first = violations[0]
  if (first) {
    throw new Error(
      `Banned legal-finality wording detected in finding "${first.findingId}" ` +
        `(rule "${first.ruleId}", field "${first.field}"): matched "${first.matchedText}"`
    )
  }
}
