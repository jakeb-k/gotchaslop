import { Buffer } from 'node:buffer'
import type { RuleMetadata } from '../../contracts.js'
import { getAuthoritativeRuleScoring } from '../../rule-scoring-defaults.js'
import { buildRedactedFinding, extractLineWindow } from './helpers.js'
import type { AuPocFinding, AuPocRule, AuPocRuleContext } from './types.js'

const RULE_METADATA: RuleMetadata = {
  id: 'au-sec-client-secret-leak',
  version: '1.0.0',
  sourceCitation:
    'OWASP Secrets Management Cheat Sheet; OAIC APP 11 Security Guidance (2025-10-03); Supabase API Key Docs',
  sourceEffectiveDate: '2025-10-03',
  jurisdiction: 'AU',
  exclusions: [
    'Does not assess server-side secrets absent from public HTTP responses, script bundles, or source maps.',
    'Does not determine whether a credential is currently active or triggers Notifiable Data Breaches duties.',
    'Privacy Act 1988 APP 11 applies only where the operator is an APP entity.',
  ],
  evidenceBoundary:
    'Inspects unauthenticated script bundles, fetched source maps, and rendered HTML from the target page; cannot verify backend key rotation or server-side access controls.',
}

interface SecretDetection {
  kind: string
  location: string
  snippet: string
  literal: string
}

const STRIPE_KEY_RE = /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9_]{12,}\b/g
const ENV_SECRET_RE =
  /\b(?:NEXT_PUBLIC_INTERNAL_SECRET|SUPABASE_SERVICE_ROLE_KEY|STRIPE_WEBHOOK_SECRET|OPENAI_API_KEY|DATABASE_URL|API_SECRET)\s*[:=]\s*['"]?([^\s'",;]{8,})['"]?/g
const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g

function isServiceRoleJwt(jwt: string, contextLine: string): boolean {
  if (/service_role/i.test(contextLine)) return true
  const parts = jwt.split('.')
  if (parts.length !== 3 || !parts[1]) return false
  try {
    const decoded = Buffer.from(parts[1], 'base64url').toString('utf8')
    return /"role"\s*:\s*"service_role"/i.test(decoded)
  } catch {
    return false
  }
}

function scanTextForSecrets(text: string, location: string): SecretDetection[] {
  const detections: SecretDetection[] = []
  const addMatches = (re: RegExp, kind: string, useCapture: boolean): void => {
    const regex = new RegExp(re.source, re.flags)
    let match: RegExpExecArray | null
    while ((match = regex.exec(text)) !== null) {
      const literal = useCapture && match[1] ? match[1] : match[0]
      const snippet = extractLineWindow(text, match.index)
      if (kind === 'jwt_candidate' && !isServiceRoleJwt(literal, snippet)) continue
      const resolvedKind = kind === 'jwt_candidate' ? 'supabase_service_role_jwt' : kind
      detections.push({ kind: resolvedKind, location, snippet, literal })
    }
  }
  addMatches(STRIPE_KEY_RE, 'stripe_secret_key', false)
  addMatches(ENV_SECRET_RE, 'env_secret_assignment', true)
  addMatches(JWT_RE, 'jwt_candidate', false)
  return detections
}

function extractSourceMapTexts(body: string): string[] {
  try {
    const parsed = JSON.parse(body) as { sourcesContent?: unknown }
    if (Array.isArray(parsed.sourcesContent)) {
      const texts = parsed.sourcesContent.filter((s): s is string => typeof s === 'string')
      if (texts.length > 0) return texts
    }
  } catch {
    // Fallback to raw source map body when JSON parsing is unavailable
  }
  return [body]
}

function collectAllDetections(context: AuPocRuleContext): SecretDetection[] {
  const { evidence } = context
  const found: SecretDetection[] = []

  for (const chunk of evidence.scriptChunks) {
    found.push(...scanTextForSecrets(chunk.body, chunk.url))
  }
  for (const mapChunk of evidence.sourceMapChunks) {
    for (const sourceText of extractSourceMapTexts(mapChunk.body)) {
      found.push(...scanTextForSecrets(sourceText, mapChunk.url))
    }
  }
  if (evidence.renderedHtml) {
    const pageLoc = evidence.finalUrl ?? evidence.targetUrl
    found.push(...scanTextForSecrets(evidence.renderedHtml, pageLoc))
  }
  return dedupeDetections(found)
}

function dedupeDetections(items: readonly SecretDetection[]): SecretDetection[] {
  const seen = new Set<string>()
  const unique: SecretDetection[] = []
  const sorted = [...items].sort((a, b) =>
    `${a.location}|${a.kind}|${a.snippet}`.localeCompare(`${b.location}|${b.kind}|${b.snippet}`)
  )
  for (const item of sorted) {
    const key = `${item.location}|${item.kind}|${item.literal}`
    if (!seen.has(key)) {
      seen.add(key)
      unique.push(item)
    }
  }
  return unique
}

export const clientSecretRule: AuPocRule = {
  metadata: RULE_METADATA,
  evaluate(context: AuPocRuleContext): AuPocFinding[] {
    const { evidence } = context
    const detections = collectAllDetections(context)
    const exposedSourceMaps = Array.from(
      new Set([...evidence.sourceMapUrls, ...evidence.sourceMapChunks.map((m) => m.url)])
    ).sort((a, b) => a.localeCompare(b))

    if (detections.length === 0 && exposedSourceMaps.length === 0) {
      return []
    }

    const secretKinds = Array.from(new Set(detections.map((d) => d.kind))).sort((a, b) =>
      a.localeCompare(b)
    )
    const extraLiterals = detections.map((d) => d.literal)
    const primaryLocation = detections[0]?.location ?? exposedSourceMaps[0] ?? evidence.targetUrl
    const rawSnippet =
      detections.length > 0
        ? detections.map((d) => `[${d.kind}] ${d.snippet}`).join(' | ')
        : `Exposed source maps: ${exposedSourceMaps.join(', ')}`

    const summaryParts: string[] = []
    if (detections.length > 0) {
      summaryParts.push(
        `Detected ${detections.length} client-exposed secret reference(s) (${secretKinds.join(', ')}) in public browser artifacts.`
      )
    }
    if (exposedSourceMaps.length > 0) {
      summaryParts.push(
        `Detected ${exposedSourceMaps.length} publicly reachable JavaScript source map(s), exposing original source text.`
      )
    }
    summaryParts.push('Rotate exposed credentials and remove secrets and source maps from client bundles.')

    return [
      buildRedactedFinding({
        rule: RULE_METADATA,
        classification: 'observed_fact',
        severity: 'critical',
        title: 'Exposed client-side secret or source map detected',
        summary: summaryParts.join(' '),
        rawSnippet,
        rawEvidence: {
          exposedSourceMaps,
          detections: detections.map((d) => ({
            kind: d.kind,
            location: d.location,
            snippet: d.snippet,
          })),
        },
        location: primaryLocation,
        ...getAuthoritativeRuleScoring(RULE_METADATA.id),
        redactor: context.redactor,
        redactionContext: context.redactionContext,
        extraSecretLiterals: extraLiterals,
      }),
    ]
  },
}
