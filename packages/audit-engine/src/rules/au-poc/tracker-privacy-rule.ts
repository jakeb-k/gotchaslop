import type { ThirdPartyRequestRecord } from '../../collector/types.js'
import type { RuleMetadata } from '../../contracts.js'
import { getAuthoritativeRuleScoring } from '../../rule-scoring-defaults.js'
import { buildRedactedFinding } from './helpers.js'
import type { AuPocFinding, AuPocRule, AuPocRuleContext } from './types.js'

const RULE_METADATA: RuleMetadata = {
  id: 'au-priv-third-party-trackers-app1-app8',
  version: '1.0.0',
  sourceCitation:
    'Privacy Act 1988 (Cth) (compilation C2020C00168, 4 June 2026); OAIC APP 1, APP 8 & Small Business Exemption',
  sourceEffectiveDate: '2026-06-04',
  jurisdiction: 'AU',
  exclusions: [
    'Conditional signal: Australian businesses with annual turnover of AUD $3M or less are generally exempt from Privacy Act 1988 APP 1 and APP 8 unless a statutory exception applies (such as health service providers, trading in personal information, Commonwealth contractors, or opt-in).',
    'Does not establish whether observed requests collect personal information or constitute an overseas disclosure under APP 8.',
  ],
  evidenceBoundary:
    'Observes outbound third-party subresource requests (such as fonts.googleapis.com and tracker pixels/scripts), DOM links to /privacy, and optional /privacy HTTP status; cannot establish operator annual turnover (AUD $3M threshold) or statutory exceptions.',
}

const TRACKER_OR_FONT_HOST_RE =
  /(?:fonts\.googleapis\.com|fonts\.gstatic\.com|googletagmanager\.com|google-analytics\.com|connect\.facebook\.net|doubleclick\.net|segment\.|mixpanel\.|hotjar\.|tracker\.|pixel)/i

const PRIVACY_LINK_RE = /<a\b[^>]*\bhref\s*=\s*['"][^'"]*privacy[^'"]*['"][^>]*>/i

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

function hasPrivacyLinkInDom(html: string | null): boolean {
  if (!html) return false
  return PRIVACY_LINK_RE.test(html)
}

export const trackerPrivacyRule: AuPocRule = {
  metadata: RULE_METADATA,
  evaluate(context: AuPocRuleContext): AuPocFinding[] {
    const { evidence, privacyPageStatus } = context
    const thirdPartyMatches = evidence.thirdPartyRequests
      .filter((req) => isObservedTrackerOrFont(req))
      .sort((a, b) => a.url.localeCompare(b.url))

    const privacyRouteMissing =
      typeof privacyPageStatus === 'number' ? privacyPageStatus >= 400 : false
    const privacyLinkMissing = !hasPrivacyLinkInDom(evidence.renderedHtml)
    const missingPrivacyDisclosure = privacyRouteMissing || privacyLinkMissing

    if (thirdPartyMatches.length === 0 || !missingPrivacyDisclosure) {
      return []
    }

    const hostnames = Array.from(new Set(thirdPartyMatches.map((r) => safeHostname(r.url)))).sort(
      (a, b) => a.localeCompare(b)
    )
    const observedUrls = thirdPartyMatches.map((r) => `${r.resourceType}:${r.url}`)
    const statusNote =
      typeof privacyPageStatus === 'number'
        ? `/privacy returned HTTP ${privacyPageStatus}`
        : 'no /privacy link observed in rendered DOM'

    return [
      buildRedactedFinding({
        rule: RULE_METADATA,
        classification: 'conditional_signal',
        severity: 'medium',
        title: 'Third-party fonts/trackers observed without visible privacy disclosure (APP 1 & APP 8)',
        summary:
          `Observed ${thirdPartyMatches.length} third-party subresource request(s) (including ` +
          `${hostnames.join(', ')}) while ${statusNote}. ` +
          'Under Privacy Act 1988 APP 1 & APP 8, this is a conditional signal only: Australian businesses at or below the AUD $3M annual turnover threshold are generally exempt unless statutory exceptions apply.',
        rawSnippet: `${observedUrls.join(' | ')} (${statusNote})`,
        rawEvidence: {
          thirdPartyRequests: thirdPartyMatches,
          privacyPageStatus: privacyPageStatus ?? null,
          privacyLinkPresentInDom: !privacyLinkMissing,
        },
        location: evidence.finalUrl ?? evidence.targetUrl,
        ...getAuthoritativeRuleScoring(RULE_METADATA.id),
        redactor: context.redactor,
        redactionContext: context.redactionContext,
      }),
    ]
  },
}
