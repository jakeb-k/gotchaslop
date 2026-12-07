import { maskSecret, Redactor, type RedactionContext } from '../redactor/index.js'

const DEFAULT_VERIFIER_REDACTOR = new Redactor()

export interface RedactAndVerifyParams {
  input: string
  redactor: Redactor
  context: RedactionContext
  extraLiterals: readonly string[]
  callerLabel?: string
  verifierRedactor?: Redactor
}

export interface RedactAndVerifyResult {
  text: string
  redactedCount: number
}

/**
 * Fail-closed validation ensuring redactionContext has non-empty, non-whitespace
 * string targetId and serverKey before any redaction or HMAC fingerprinting runs.
 */
export function assertValidRedactionContext(
  context: RedactionContext,
  callerLabel = 'Remediation'
): void {
  if (
    !context ||
    typeof context.targetId !== 'string' ||
    context.targetId.trim().length === 0 ||
    typeof context.serverKey !== 'string' ||
    context.serverKey.trim().length === 0
  ) {
    throw new Error(
      `${callerLabel} fail-closed: redactionContext requires non-empty targetId and serverKey.`
    )
  }
}

function normalizeExtraLiterals(extraLiterals: readonly string[]): string[] {
  const unique = new Set<string>()
  for (const literal of extraLiterals) {
    if (typeof literal !== 'string' || !literal || !literal.trim()) continue
    unique.add(literal)
  }
  return Array.from(unique).sort((a, b) => b.length - a.length || a.localeCompare(b))
}

/**
 * Redacts default secret patterns + longest-first extra literals, then performs
 * a fail-closed post-redaction verification pass ensuring zero raw secrets remain.
 */
export function redactAndVerifyText(params: RedactAndVerifyParams): RedactAndVerifyResult {
  const label = params.callerLabel ?? 'Redaction gate'
  const verifier = params.verifierRedactor ?? DEFAULT_VERIFIER_REDACTOR

  const first = params.redactor.redactString(params.input, params.context)
  const sortedLiterals = normalizeExtraLiterals(params.extraLiterals)

  let text = first.text
  let extraCount = 0
  for (const literal of sortedLiterals) {
    if (!text.includes(literal)) continue
    text = text.split(literal).join(maskSecret(literal))
    extraCount += 1
  }

  const remaining = verifier.redactString(text, params.context)
  if (remaining.matches.length > 0) {
    throw new Error(
      `${label} failed closed: raw secret pattern (${remaining.matches[0]?.kind}) remained after scrubbing.`
    )
  }

  for (const literal of sortedLiterals) {
    if (text.includes(literal)) {
      throw new Error(
        `${label} failed closed: explicit secret literal remained after scrubbing.`
      )
    }
  }

  return {
    text,
    redactedCount: first.matches.length + extraCount,
  }
}
