import { BANNED_LEGAL_FINALITY_PATTERNS } from '../rules/au-poc/wording-guard.js'

export interface TextWordingViolation {
  context: string
  matchedText: string
  pattern: string
}

/**
 * Checks arbitrary remediation or LLM text against banned legal-finality wording.
 */
export function findBannedWordingInText(
  text: string,
  context = 'remediation_text'
): TextWordingViolation | null {
  for (const pattern of BANNED_LEGAL_FINALITY_PATTERNS) {
    const match = pattern.exec(text)
    if (match) {
      return {
        context,
        matchedText: match[0],
        pattern: pattern.source,
      }
    }
  }
  return null
}

/**
 * Throws if remediation, prompt, checklist, or LLM text contains banned legal-finality wording.
 */
export function assertNoBannedWordingText(text: string, context = 'remediation_text'): void {
  const violation = findBannedWordingInText(text, context)
  if (violation) {
    throw new Error(
      `Banned legal-finality wording detected in ${violation.context}: matched "${violation.matchedText}"`
    )
  }
}
