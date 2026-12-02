import { createHmac } from 'node:crypto'
import type { RedactedPayload, RedactedSecretMatch } from '../contracts.js'

export interface RedactionContext {
  targetId: string
  serverKey: string
}

export interface SecretPatternRule {
  kind: string
  pattern: RegExp
}

const DEFAULT_SECRET_PATTERNS: readonly SecretPatternRule[] = [
  {
    kind: 'stripe_secret_key',
    pattern: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9_]{12,}\b/g,
  },
  {
    kind: 'stripe_webhook_secret',
    pattern: /\bwhsec_[A-Za-z0-9_]{12,}\b/g,
  },
  {
    kind: 'jwt_token',
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  },
  {
    kind: 'github_token',
    pattern: /\b(?:ghp|gho|ghs|ghu)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  },
  {
    kind: 'aws_access_key_id',
    pattern: /\bAKIA[0-9A-Z]{16}\b/g,
  },
  {
    kind: 'bearer_token',
    pattern: /\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*/gi,
  },
  {
    kind: 'env_secret_assignment',
    pattern:
      /\b(?:NEXT_PUBLIC_INTERNAL_SECRET|SUPABASE_SERVICE_ROLE_KEY|STRIPE_WEBHOOK_SECRET|OPENAI_API_KEY|DATABASE_URL|API_SECRET)\s*[:=]\s*['"]?([^\s'",;]{8,})['"]?/g,
  },
]

export function computeSecretFingerprint(
  secretLiteral: string,
  targetId: string,
  serverKey: string
): string {
  if (!serverKey) {
    throw new Error('Redactor requires a non-empty serverKey for HMAC-SHA256 fingerprinting.')
  }
  return createHmac('sha256', serverKey).update(`${targetId}:${secretLiteral}`).digest('hex')
}

export function maskSecret(secretLiteral: string): string {
  const trimmed = secretLiteral.trim()
  if (trimmed.length <= 8) {
    return '***[REDACTED]'
  }
  const prefixLength = Math.min(8, Math.floor(trimmed.length / 3))
  return `${trimmed.slice(0, prefixLength)}***[REDACTED]`
}

export class Redactor {
  private readonly rules: readonly SecretPatternRule[]

  constructor(customRules?: readonly SecretPatternRule[]) {
    this.rules = customRules ?? DEFAULT_SECRET_PATTERNS
  }

  redactString(
    input: string,
    context: RedactionContext
  ): { text: string; matches: RedactedSecretMatch[] } {
    let text = input
    const matches: RedactedSecretMatch[] = []

    for (const rule of this.rules) {
      const regex = new RegExp(rule.pattern.source, rule.pattern.flags)
      text = text.replace(regex, (fullMatch, capturedSecret?: string) => {
        const hasCaptured = typeof capturedSecret === 'string' && capturedSecret.length > 0
        const secretValue = hasCaptured ? capturedSecret : fullMatch

        // Prevent double-redaction of values already replaced by an earlier, more specific rule.
        if (secretValue.includes('***[REDACTED]')) {
          return fullMatch
        }

        const masked = maskSecret(secretValue)
        const fingerprintHmac = computeSecretFingerprint(
          secretValue,
          context.targetId,
          context.serverKey
        )

        matches.push({
          kind: rule.kind,
          maskedPreview: masked,
          fingerprintHmac,
        })

        if (hasCaptured) {
          const valueIndex = fullMatch.lastIndexOf(capturedSecret)
          if (valueIndex >= 0) {
            return (
              fullMatch.slice(0, valueIndex) +
              masked +
              fullMatch.slice(valueIndex + capturedSecret.length)
            )
          }
        }
        return masked
      })
    }

    return { text, matches }
  }

  redactPayload<T>(payload: T, context: RedactionContext): RedactedPayload<T> {
    const collected: RedactedSecretMatch[] = []

    const walk = (value: unknown): unknown => {
      if (typeof value === 'string') {
        const { text, matches } = this.redactString(value, context)
        collected.push(...matches)
        return text
      }

      if (Array.isArray(value)) {
        return value.map((item) => walk(item))
      }

      if (value !== null && typeof value === 'object') {
        const result: Record<string, unknown> = {}
        for (const [key, entry] of Object.entries(value)) {
          const isSensitiveHeader = /^(?:authorization|cookie|set-cookie|x-api-key)$/i.test(key)
          if (isSensitiveHeader && typeof entry === 'string') {
            const fingerprintHmac = computeSecretFingerprint(
              entry,
              context.targetId,
              context.serverKey
            )
            const maskedPreview = maskSecret(entry)
            collected.push({
              kind: `header_${key.toLowerCase()}`,
              maskedPreview,
              fingerprintHmac,
            })
            result[key] = maskedPreview
          } else if (isSensitiveHeader && Array.isArray(entry)) {
            result[key] = entry.map((headerItem) => {
              if (typeof headerItem !== 'string') {
                return walk(headerItem)
              }
              const fingerprintHmac = computeSecretFingerprint(
                headerItem,
                context.targetId,
                context.serverKey
              )
              const maskedPreview = maskSecret(headerItem)
              collected.push({
                kind: `header_${key.toLowerCase()}`,
                maskedPreview,
                fingerprintHmac,
              })
              return maskedPreview
            })
          } else {
            result[key] = walk(entry)
          }
        }
        return result
      }

      return value
    }

    const data = walk(payload) as T
    return {
      data,
      redactedCount: collected.length,
      matches: collected,
    }
  }
}
