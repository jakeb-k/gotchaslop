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
    kind: 'pem_private_key',
    pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  },
  {
    kind: 'url_userinfo_credential',
    pattern: /https?:\/\/[^/\s:@]+:([^/\s@]+)@/g,
  },
  {
    kind: 'inline_cookie_header',
    pattern: /(?<![\w-])(?:set-cookie|cookie)\s*:\s*([^\r\n]+)/gi,
  },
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

const SENSITIVE_KEY_PATTERN =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|password|passwd|secret|access_?token|refresh_?token|auth_?token|id_?token|session_?token|session_?id|api_?key|private_?key)$/i

const SENSITIVE_HEADER_KEYS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
])

function isCookieRecord(record: Record<string, unknown>): boolean {
  return (
    typeof record.name === 'string' &&
    typeof record.value === 'string' &&
    ('domain' in record || 'path' in record || 'sameSite' in record)
  )
}

function redactLiteral(
  secret: string,
  kind: string,
  context: RedactionContext,
  collected: RedactedSecretMatch[]
): string {
  if (!secret || secret.includes('***[REDACTED]')) {
    return secret
  }
  const fingerprintHmac = computeSecretFingerprint(secret, context.targetId, context.serverKey)
  const maskedPreview = maskSecret(secret)
  collected.push({ kind, maskedPreview, fingerprintHmac })
  return maskedPreview
}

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
  const prefixLength = Math.min(6, Math.floor(trimmed.length / 3))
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

    const redactSensitiveEntry = (key: string, entry: unknown): unknown => {
      const lowerKey = key.toLowerCase()
      const kind = SENSITIVE_HEADER_KEYS.has(lowerKey)
        ? `header_${lowerKey}`
        : `field_${lowerKey}`
      if (typeof entry === 'string') {
        return redactLiteral(entry, kind, context, collected)
      }
      if (Array.isArray(entry)) {
        return entry.map((item) =>
          typeof item === 'string' ? redactLiteral(item, kind, context, collected) : walk(item)
        )
      }
      return walk(entry)
    }

    const walkObject = (obj: Record<string, unknown>): Record<string, unknown> => {
      const cookieRecord = isCookieRecord(obj)
      const result: Record<string, unknown> = {}
      for (const [key, entry] of Object.entries(obj)) {
        if (cookieRecord && key === 'value' && typeof entry === 'string') {
          result[key] = redactLiteral(entry, 'cookie_value', context, collected)
        } else if (SENSITIVE_KEY_PATTERN.test(key)) {
          result[key] = redactSensitiveEntry(key, entry)
        } else {
          result[key] = walk(entry)
        }
      }
      return result
    }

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
        return walkObject(value as Record<string, unknown>)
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
