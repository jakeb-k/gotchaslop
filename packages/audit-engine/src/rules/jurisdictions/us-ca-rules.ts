import type { ThirdPartyRequestRecord } from '../../collector/types.js'
import type { RuleMetadata } from '../../contracts.js'
import { getAuthoritativeRuleScoring } from '../../rule-scoring-defaults.js'
import { buildRedactedFinding } from '../au-poc/helpers.js'
import type { AuPocFinding, AuPocRule, AuPocRuleContext } from '../au-poc/types.js'

const CALOPPA_RULE_METADATA: RuleMetadata = {
  id: 'us-ca-caloppa-privacy-policy',
  version: '1.0.0',
  sourceCitation: 'California Online Privacy Protection Act (CalOPPA), Cal. Bus. & Prof. Code §§ 22575–22579',
  sourceEffectiveDate: '2004-07-01',
  jurisdiction: 'US-CA',
  exclusions: [
    'CalOPPA applies with a $0 revenue threshold to operators of commercial websites or online services collecting personally identifiable information from California residents.',
    'Does not establish whether California residents use the service or evaluate off-page privacy policy disclosures.',
  ],
  evidenceBoundary:
    'Inspects rendered DOM for a conspicuous privacy policy link and optional /privacy HTTP status alongside observed PII collection cues (forms, cookies, Web Storage, third-party requests); cannot verify off-page disclosures.',
}

const CCPA_RULE_METADATA: RuleMetadata = {
  id: 'us-ca-ccpa-cpra-trackers',
  version: '1.0.0',
  sourceCitation:
    'California Consumer Privacy Act / California Privacy Rights Act (CCPA/CPRA), Cal. Civ. Code §§ 1798.100–1798.199.100',
  sourceEffectiveDate: '2025-01-01',
  jurisdiction: 'US-CA',
  exclusions: [
    'Conditional signal: CCPA/CPRA applies only to for-profit businesses meeting at least one statutory threshold: USD $26.625M annual gross revenue, buying/selling/sharing personal information of 100k-consumer (100,000+) households/consumers, or deriving 50%-revenue from selling/sharing personal information.',
    'Does not establish whether observed third-party subrequests constitute a statutory sale or sharing of personal information.',
  ],
  evidenceBoundary:
    'Observes outbound third-party tracker/font/pixel requests and absence of conspicuous /privacy or "Do Not Sell or Share" links in rendered DOM; cannot verify USD $26.625M annual gross revenue, 100k-consumer volume, or 50%-revenue thresholds.',
}

const PRIVACY_LINK_RE =
  /<a\b[^>]*\bhref\s*=\s*['"][^'"]*privacy[^'"]*['"][^>]*>|<a\b[^>]*>[^<]*\bprivacy\b[^<]*<\/a>/i
const DO_NOT_SELL_LINK_RE =
  /<a\b[^>]*>[^<]*(?:do\s+not\s+sell|your\s+privacy\s+choices|limit\s+the\s+use)[^<]*<\/a>/i
const TRACKER_OR_FONT_HOST_RE =
  /(?:fonts\.googleapis\.com|fonts\.gstatic\.com|googletagmanager\.com|google-analytics\.com|connect\.facebook\.net|doubleclick\.net|segment\.|mixpanel\.|hotjar\.|tracker\.|pixel)/i

function hasPrivacyLink(html: string | null): boolean {
  return Boolean(html && PRIVACY_LINK_RE.test(html))
}

function hasOptOutLink(html: string | null): boolean {
  return Boolean(html && DO_NOT_SELL_LINK_RE.test(html))
}

function safeHostname(rawUrl: string): string {
  try {
    return new URL(rawUrl).hostname
  } catch {
    return rawUrl
  }
}

function isObservedTrackerOrFont(req: ThirdPartyRequestRecord): boolean {
  if (TRACKER_OR_FONT_HOST_RE.test(req.url)) return true
  return req.resourceType === 'script' || req.resourceType === 'image' || req.resourceType === 'stylesheet'
}

function collectObservedPiiSignals(context: AuPocRuleContext): string[] {
  const { evidence } = context
  const signals: string[] = []
  if (evidence.cookies.length > 0) signals.push(`${evidence.cookies.length} cookie(s)`)
  if (Object.keys(evidence.localStorage).length > 0) signals.push('localStorage entries')
  if (evidence.thirdPartyRequests.length > 0) {
    signals.push(`${evidence.thirdPartyRequests.length} third-party request(s)`)
  }
  if (/<input\b[^>]*type\s*=\s*['"]email['"]/i.test(evidence.renderedHtml ?? '')) {
    signals.push('email input form')
  }
  return signals
}

export const usCaCaloppaPrivacyPolicyRule: AuPocRule = {
  metadata: CALOPPA_RULE_METADATA,
  evaluate(context: AuPocRuleContext): AuPocFinding[] {
    const { evidence, privacyPageStatus } = context
    const privacyLinkPresent = hasPrivacyLink(evidence.renderedHtml)
    const privacyRouteMissing =
      typeof privacyPageStatus === 'number' ? privacyPageStatus >= 400 : false

    if (privacyLinkPresent && !privacyRouteMissing) {
      return []
    }

    const piiSignals = collectObservedPiiSignals(context)
    const statusDetail =
      typeof privacyPageStatus === 'number'
        ? `/privacy returned HTTP ${privacyPageStatus}`
        : 'no conspicuous privacy policy link found in rendered DOM'

    const snippetParts = [statusDetail]
    if (!privacyLinkPresent) snippetParts.push('missing conspicuous privacy link in DOM')
    if (piiSignals.length > 0) snippetParts.push(`observed PII surface: ${piiSignals.join(', ')}`)

    return [
      buildRedactedFinding({
        rule: CALOPPA_RULE_METADATA,
        classification: 'observed_fact',
        severity: 'high',
        title: 'Conspicuous privacy policy link or /privacy endpoint missing (CalOPPA signal)',
        summary:
          `Observed missing privacy disclosure (${snippetParts.join('; ')}). ` +
          'CalOPPA (Cal. Bus. & Prof. Code §§ 22575–22579) carries a $0 revenue threshold and requires commercial operators collecting PII from California residents to post a conspicuous privacy policy link.',
        rawSnippet: snippetParts.join(' | '),
        rawEvidence: {
          privacyLinkPresentInDom: privacyLinkPresent,
          privacyPageStatus: privacyPageStatus ?? null,
          observedPiiSignals: piiSignals,
        },
        location: evidence.finalUrl ?? evidence.targetUrl,
        ...getAuthoritativeRuleScoring(CALOPPA_RULE_METADATA.id),
        redactor: context.redactor,
        redactionContext: context.redactionContext,
      }),
    ]
  },
}

export const usCaCcpaCpraTrackersRule: AuPocRule = {
  metadata: CCPA_RULE_METADATA,
  evaluate(context: AuPocRuleContext): AuPocFinding[] {
    const { evidence, privacyPageStatus } = context
    const thirdPartyMatches = evidence.thirdPartyRequests
      .filter((req) => isObservedTrackerOrFont(req))
      .sort((a, b) => a.url.localeCompare(b.url))

    if (thirdPartyMatches.length === 0) {
      return []
    }

    const privacyLinkMissing = !hasPrivacyLink(evidence.renderedHtml)
    const privacyRouteMissing =
      typeof privacyPageStatus === 'number' ? privacyPageStatus >= 400 : false
    const optOutLinkPresent = hasOptOutLink(evidence.renderedHtml)

    if (!privacyLinkMissing && !privacyRouteMissing && optOutLinkPresent) {
      return []
    }

    const hostnames = Array.from(new Set(thirdPartyMatches.map((r) => safeHostname(r.url)))).sort(
      (a, b) => a.localeCompare(b)
    )
    const missingItems: string[] = []
    if (privacyLinkMissing || privacyRouteMissing) missingItems.push('privacy disclosure')
    if (!optOutLinkPresent) missingItems.push('Do Not Sell or Share / Your Privacy Choices link')

    const observedUrls = thirdPartyMatches.map((r) => `${r.resourceType}:${r.url}`)
    const statusNote =
      typeof privacyPageStatus === 'number'
        ? `/privacy returned HTTP ${privacyPageStatus}`
        : `missing ${missingItems.join(' and ')}`

    return [
      buildRedactedFinding({
        rule: CCPA_RULE_METADATA,
        classification: 'conditional_signal',
        severity: 'medium',
        title: 'Third-party trackers/fonts observed without CCPA/CPRA sale-or-sharing disclosure cues',
        summary:
          `Observed ${thirdPartyMatches.length} third-party subresource request(s) (${hostnames.join(', ')}) ` +
          `with ${missingItems.join(' and ')} absent. ` +
          'Under CCPA/CPRA, this is a conditional signal only: statutory duties apply only to businesses meeting the USD $26.625M annual gross revenue, 100k-consumer (100,000+), or 50%-revenue thresholds.',
        rawSnippet: `${observedUrls.join(' | ')} (${statusNote})`,
        rawEvidence: {
          thirdPartyRequests: thirdPartyMatches,
          privacyPageStatus: privacyPageStatus ?? null,
          privacyLinkPresentInDom: !privacyLinkMissing,
          optOutLinkPresentInDom: optOutLinkPresent,
          thresholds: ['USD $26.625M annual gross revenue', '100k-consumer', '50%-revenue'],
        },
        location: evidence.finalUrl ?? evidence.targetUrl,
        ...getAuthoritativeRuleScoring(CCPA_RULE_METADATA.id),
        redactor: context.redactor,
        redactionContext: context.redactionContext,
      }),
    ]
  },
}

export const US_CA_ONLY_RULES: readonly AuPocRule[] = [
  usCaCaloppaPrivacyPolicyRule,
  usCaCcpaCpraTrackersRule,
]
