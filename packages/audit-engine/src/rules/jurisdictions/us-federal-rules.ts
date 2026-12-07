import type { RuleMetadata } from '../../contracts.js'
import { getAuthoritativeRuleScoring } from '../../rule-scoring-defaults.js'
import { buildRedactedFinding, extractLineWindow, truncateRedactedText } from '../au-poc/helpers.js'
import type { AuPocFinding, AuPocRule, AuPocRuleContext } from '../au-poc/types.js'

const FTC_RULE_METADATA: RuleMetadata = {
  id: 'us-ftc-ai-claims',
  version: '1.0.0',
  sourceCitation: 'FTC Act Section 5 (15 U.S.C. § 45); FTC Operation AI Comply (2024)',
  sourceEffectiveDate: '2024-09-25',
  jurisdiction: 'US-Federal',
  exclusions: [
    'FTC Act Section 5 applies with a $0 revenue threshold (no small-business revenue exemption).',
    'Does not assess whether the operator holds objective substantiation or evaluate off-page agreements.',
  ],
  evidenceBoundary:
    'Matches explicit absolute AI outcome guarantees, blanket no-refund statements, and buried auto-renewal/hidden-subscription wording in rendered DOM copy; cannot inspect backend billing or off-page terms.',
}

const COPPA_RULE_METADATA: RuleMetadata = {
  id: 'us-coppa-lead',
  version: '1.0.0',
  sourceCitation:
    'Children’s Online Privacy Protection Act (15 U.S.C. §§ 6501–6506); 16 C.F.R. Part 312 (COPPA Rule)',
  sourceEffectiveDate: '2025-04-22',
  jurisdiction: 'US-Federal',
  exclusions: [
    'Conditional signal: COPPA duties apply only where the service is directed to children under 13 or the operator has actual knowledge of collecting personal information from children under 13.',
    'Rendered DOM inspection cannot establish audience demographics, operator actual knowledge, or backend age-verification controls.',
  ],
  evidenceBoundary:
    'Observes email/personal-data collection forms, child-directed keywords, and visible age-gate controls in rendered HTML/DOM; cannot verify operator actual knowledge or parental-consent workflows.',
}

interface FtcCuePattern {
  category: 'exaggerated_ai_claim' | 'no_refund_cue' | 'hidden_subscription_cue'
  pattern: RegExp
}

const FTC_CUE_PATTERNS: readonly FtcCuePattern[] = [
  {
    category: 'exaggerated_ai_claim',
    pattern:
      /\b100%\s+guaranteed\b|\bzero\s+risk\b|\binstant\s+regulator\s+approval\b|\bnever\s+worry\s+about\s+audits\b/gi,
  },
  {
    category: 'no_refund_cue',
    pattern:
      /\bno\s+refunds?\s+under\s+any\s+circumstances\b|\ball\s+sales\s+strictly\s+final\b|\bnon-refundable\b/gi,
  },
  {
    category: 'hidden_subscription_cue',
    pattern:
      /\bautomatic\b[^.]{0,80}\b(?:renewal|auto-?renew)\b|\bunless\s+cancelled\s+by\s+certified\s+postal\s+mail\b/gi,
  },
]

interface MatchedFtcCue {
  category: FtcCuePattern['category']
  matchedText: string
  excerpt: string
}

function scanDomForFtcCues(text: string): MatchedFtcCue[] {
  const cues: MatchedFtcCue[] = []
  for (const { category, pattern } of FTC_CUE_PATTERNS) {
    const regex = new RegExp(pattern.source, pattern.flags)
    let match: RegExpExecArray | null
    while ((match = regex.exec(text)) !== null) {
      cues.push({
        category,
        matchedText: match[0],
        excerpt: truncateRedactedText(extractLineWindow(text, match.index), 220),
      })
    }
  }
  return cues.sort((a, b) =>
    `${a.category}|${a.matchedText}`.localeCompare(`${b.category}|${b.matchedText}`)
  )
}

export const usFtcAiClaimsRule: AuPocRule = {
  metadata: FTC_RULE_METADATA,
  evaluate(context: AuPocRuleContext): AuPocFinding[] {
    const { evidence } = context
    const sourceText = evidence.domText ?? ''
    if (!sourceText.trim()) return []

    const cues = scanDomForFtcCues(sourceText)
    if (cues.length === 0) return []

    const categories = Array.from(new Set(cues.map((c) => c.category))).sort((a, b) =>
      a.localeCompare(b)
    )
    const rawSnippet = cues.map((c) => `[${c.category}] ${c.matchedText}`).join(' | ')

    return [
      buildRedactedFinding({
        rule: FTC_RULE_METADATA,
        classification: 'observed_fact',
        severity: 'high',
        title: 'Deceptive AI guarantee, no-refund, or hidden-subscription cues observed (FTC Section 5)',
        summary:
          `Observed ${cues.length} FTC Section 5 (Operation AI Comply) claim/billing cue(s) (${categories.join(', ')}) in rendered page text. ` +
          'Under FTC Section 5 ($0 revenue threshold), absolute AI outcome guarantees, blanket no-refund phrasing, and restrictive auto-renewal terms warrant substantiation and disclosure review.',
        rawSnippet,
        rawEvidence: {
          categories,
          matchedCues: cues,
        },
        location: evidence.finalUrl ?? evidence.targetUrl,
        ...getAuthoritativeRuleScoring(FTC_RULE_METADATA.id),
        redactor: context.redactor,
        redactionContext: context.redactionContext,
      }),
    ]
  },
}

const FORM_BLOCK_RE = /<form\b[^>]*>([\s\S]*?)<\/form>/gi
const PERSONAL_INPUT_RE =
  /(?<![\w-])(?:type\s*=\s*['"]email['"]|name\s*=\s*['"](?:email|username|phone|birthdate|dob|age)['"])/i
const CHILD_DIRECTED_RE =
  /\b(?:for\s+kids|children\s+under\s+13|under\s+13\s+years|kids\s+mode|junior\s+account|classroom\s+students)\b/gi
const AGE_GATE_RE =
  /\b(?:date\s+of\s+birth|verify\s+your\s+age|must\s+be\s+(?:13|16|18)\s+or\s+older|parental\s+consent|age\s+gate)\b/i

function countPersonalDataForms(html: string): number {
  const regex = new RegExp(FORM_BLOCK_RE.source, FORM_BLOCK_RE.flags)
  let count = 0
  let match: RegExpExecArray | null
  while ((match = regex.exec(html)) !== null) {
    if (PERSONAL_INPUT_RE.test(match[1] ?? '')) {
      count += 1
    }
  }
  return count
}

function collectChildCues(text: string): string[] {
  const matches = text.match(CHILD_DIRECTED_RE) ?? []
  return Array.from(new Set(matches.map((m) => m.trim()))).sort((a, b) => a.localeCompare(b))
}

export const usCoppaLeadRule: AuPocRule = {
  metadata: COPPA_RULE_METADATA,
  evaluate(context: AuPocRuleContext): AuPocFinding[] {
    const { evidence } = context
    const html = evidence.renderedHtml ?? ''
    const text = evidence.domText ?? ''

    const personalDataFormCount = countPersonalDataForms(html)
    const childDirectedCues = collectChildCues(text)
    const ageGateObserved = AGE_GATE_RE.test(text) || AGE_GATE_RE.test(html)

    if ((personalDataFormCount === 0 && childDirectedCues.length === 0) || ageGateObserved) {
      return []
    }

    const snippetParts: string[] = []
    if (personalDataFormCount > 0) {
      snippetParts.push(`${personalDataFormCount} email/personal-data collection form(s) without visible age-gate`)
    }
    if (childDirectedCues.length > 0) {
      snippetParts.push(`child-directed cues: ${childDirectedCues.join(', ')}`)
    }

    return [
      buildRedactedFinding({
        rule: COPPA_RULE_METADATA,
        classification: 'conditional_signal',
        severity: 'info',
        title: 'COPPA audience & age-gate lead observed on personal-data collection surface',
        summary:
          `Observed ${snippetParts.join('; ')}. ` +
          'This is a conditional COPPA lead only: 16 C.F.R. Part 312 obligations apply only if the service is directed to children under 13 or the operator has actual knowledge of collecting personal information from children under 13.',
        rawSnippet: snippetParts.join(' | '),
        rawEvidence: {
          personalDataFormCount,
          childDirectedCues,
          ageGateObserved,
        },
        location: evidence.finalUrl ?? evidence.targetUrl,
        ...getAuthoritativeRuleScoring(COPPA_RULE_METADATA.id),
        redactor: context.redactor,
        redactionContext: context.redactionContext,
      }),
    ]
  },
}

export const US_FEDERAL_RULES: readonly AuPocRule[] = [usFtcAiClaimsRule, usCoppaLeadRule]
