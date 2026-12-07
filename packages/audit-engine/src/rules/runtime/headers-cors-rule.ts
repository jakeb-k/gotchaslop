import type { JurisdictionProfile, RuleMetadata } from '../../contracts.js'
import { buildRedactedFinding } from '../au-poc/helpers.js'
import type { AuPocFinding, AuPocRule, AuPocRuleContext } from '../au-poc/types.js'

const BUILDER_PREVIEW_MARKER_RE =
  /data-lovable-preview|lovable-demo-fixture|lovable\.app|data-bolt-preview|bolt\.new/i

const IFRAME_SAFE_DEFAULTS = [
  'X-Content-Type-Options: nosniff',
  'Referrer-Policy: strict-origin-when-cross-origin',
]

function buildMetadata(jurisdiction: JurisdictionProfile): RuleMetadata {
  return {
    id: 'runtime-sec-http-headers-cors',
    version: '1.0.0',
    sourceCitation:
      'OWASP HTTP Headers Cheat Sheet; OWASP Cross-Origin Resource Sharing (CORS) Security Guidance',
    sourceEffectiveDate: '2026-01-01',
    jurisdiction,
    exclusions: [
      'Inspects main-document HTTP response headers only; does not inspect reverse-proxy rules on API routes or static assets.',
      'Preserves builder preview iframe compatibility by recommending iframe-safe defaults rather than restrictive framing blocks.',
    ],
    evidenceBoundary:
      'Evaluates captured main-document HTTP response headers and rendered HTML builder markers; cannot evaluate upstream CDN, WAF, or API-endpoint CORS policies.',
  }
}

function normalizeHeaderLookup(headers: Record<string, string>): Record<string, string> {
  const normalized: Record<string, string> = {}
  for (const [key, value] of Object.entries(headers)) {
    normalized[key.toLowerCase()] = value.trim()
  }
  return normalized
}

function isHttpsTarget(rawUrl: string): boolean {
  try {
    return new URL(rawUrl).protocol === 'https:'
  } catch {
    return rawUrl.toLowerCase().startsWith('https://')
  }
}

interface HeaderInspection {
  issues: string[]
  missingHeaders: string[]
  permissiveCorsWildcardCredentials: boolean
  builderPreviewDetected: boolean
}

function checkMissingHeader(
  headers: Record<string, string>,
  resolvedUrl: string
): string[] {
  const missing: string[] = []
  const xcto = headers['x-content-type-options'] ?? ''
  if (!xcto.toLowerCase().includes('nosniff')) {
    missing.push('X-Content-Type-Options: nosniff')
  }
  if (!headers['referrer-policy']) {
    missing.push('Referrer-Policy')
  }
  if (isHttpsTarget(resolvedUrl) && !headers['strict-transport-security']) {
    missing.push('Strict-Transport-Security')
  }
  return missing
}

function inspectHeaders(
  headers: Record<string, string>,
  resolvedUrl: string,
  renderedHtml: string | null
): HeaderInspection {
  const missingHeaders = checkMissingHeader(headers, resolvedUrl)
  const issues = missingHeaders.map((header) =>
    header === 'Strict-Transport-Security'
      ? 'missing Strict-Transport-Security on HTTPS'
      : `missing ${header}`
  )

  const acao = headers['access-control-allow-origin'] ?? ''
  const acac = headers['access-control-allow-credentials'] ?? ''
  const permissiveCorsWildcardCredentials = acao === '*' && acac.toLowerCase() === 'true'
  if (permissiveCorsWildcardCredentials) {
    issues.push(
      'overly permissive Access-Control-Allow-Origin: * paired with Access-Control-Allow-Credentials: true'
    )
  }

  return {
    issues,
    missingHeaders,
    permissiveCorsWildcardCredentials,
    builderPreviewDetected: Boolean(renderedHtml && BUILDER_PREVIEW_MARKER_RE.test(renderedHtml)),
  }
}

export function createHeadersCorsRule(jurisdiction: JurisdictionProfile = 'AU'): AuPocRule {
  const metadata = buildMetadata(jurisdiction)

  return {
    metadata,
    evaluate(context: AuPocRuleContext): AuPocFinding[] {
      const { evidence } = context
      const resolvedUrl = evidence.finalUrl ?? evidence.targetUrl
      const headers = normalizeHeaderLookup(evidence.responseHeaders)
      const inspection = inspectHeaders(headers, resolvedUrl, evidence.renderedHtml)

      if (inspection.issues.length === 0) {
        return []
      }

      const previewNote = inspection.builderPreviewDetected
        ? ' Builder preview markers (Lovable/Bolt) were observed; keep iframe-safe defaults (X-Content-Type-Options: nosniff and Referrer-Policy: strict-origin-when-cross-origin) so preview iframes continue rendering.'
        : ' Apply iframe-safe defaults (X-Content-Type-Options: nosniff and Referrer-Policy: strict-origin-when-cross-origin).'

      return [
        buildRedactedFinding({
          rule: metadata,
          classification: 'observed_fact',
          severity: 'medium',
          title: 'Missing defensive HTTP headers or overly permissive CORS configuration observed',
          summary:
            `Observed ${inspection.issues.length} HTTP header/CORS issue(s): ${inspection.issues.join('; ')}.${previewNote}`,
          rawSnippet: inspection.issues.join(' | '),
          rawEvidence: {
            missingHeaders: inspection.missingHeaders,
            permissiveCorsWildcardCredentials: inspection.permissiveCorsWildcardCredentials,
            builderPreviewDetected: inspection.builderPreviewDetected,
            recommendedIframeSafeDefaults: IFRAME_SAFE_DEFAULTS,
          },
          location: resolvedUrl,
          confidenceLevel: 'high_deterministic_ast',
          regressionRiskTier: inspection.permissiveCorsWildcardCredentials
            ? 'medium_assisted'
            : 'low_deterministic',
          redactor: context.redactor,
          redactionContext: context.redactionContext,
        }),
      ]
    },
  }
}

export const headersCorsRule: AuPocRule = createHeadersCorsRule('AU')
