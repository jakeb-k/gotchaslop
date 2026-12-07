import type { RuleMetadata } from '../../contracts.js'
import { getAuthoritativeRuleScoring } from '../../rule-scoring-defaults.js'
import { buildRedactedFinding } from './helpers.js'
import type { AuPocFinding, AuPocRule, AuPocRuleContext } from './types.js'

const RULE_METADATA: RuleMetadata = {
  id: 'au-spam-act-electronic-messaging',
  version: '1.0.0',
  sourceCitation: 'Spam Act 2003 (Cth); ACMA Commercial Electronic Messaging Guidance',
  sourceEffectiveDate: '2024-01-01',
  jurisdiction: 'AU',
  exclusions: [
    'Never determines recipient consent validity, sender identification sufficiency, or unsubscribe processing from public page observation.',
    'Spam Act 2003 obligations have no small-business turnover exemption ($0 threshold) when sending commercial electronic messages.',
  ],
  evidenceBoundary:
    'Observes only whether a visible email-capture or signup form is present in the rendered DOM; cannot observe consent records, sent messages, or unsubscribe workflows.',
}

const FORM_BLOCK_RE = /<form\b[^>]*>([\s\S]*?)<\/form>/gi
const EMAIL_INPUT_RE = /(?<![\w-])(?:type\s*=\s*['"]email['"]|name\s*=\s*['"]email['"])/i

function countEmailForms(html: string): number {
  const regex = new RegExp(FORM_BLOCK_RE.source, FORM_BLOCK_RE.flags)
  let count = 0
  let match: RegExpExecArray | null
  while ((match = regex.exec(html)) !== null) {
    if (EMAIL_INPUT_RE.test(match[1] ?? '')) {
      count += 1
    }
  }
  return count
}

export const spamActRule: AuPocRule = {
  metadata: RULE_METADATA,
  evaluate(context: AuPocRuleContext): AuPocFinding[] {
    const { evidence } = context
    const html = evidence.renderedHtml ?? ''
    const observedFormCount = countEmailForms(html)
    const formObserved = observedFormCount > 0

    const snippet = formObserved
      ? `Observed ${observedFormCount} visible email-capture/signup form(s) in DOM.`
      : 'No visible email-capture/signup form observed in rendered DOM.'

    return [
      buildRedactedFinding({
        rule: RULE_METADATA,
        classification: 'cannot_determine',
        severity: 'info',
        title: 'AU Spam Act 2003 electronic-message consent and unsubscribe cannot be determined',
        summary:
          `${snippet} Applicability and obligations under the Spam Act 2003 (consent, sender identification, and functional unsubscribe) cannot be determined from unauthenticated DOM inspection alone.`,
        rawSnippet: snippet,
        rawEvidence: {
          signupEmailFormObserved: formObserved,
          observedFormCount,
        },
        location: evidence.finalUrl ?? evidence.targetUrl,
        ...getAuthoritativeRuleScoring(RULE_METADATA.id),
        redactor: context.redactor,
        redactionContext: context.redactionContext,
      }),
    ]
  },
}
