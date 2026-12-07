import type { RuleMetadata } from '../../contracts.js'
import { getAuthoritativeRuleScoring } from '../../rule-scoring-defaults.js'
import { buildRedactedFinding, extractLineWindow, truncateRedactedText } from './helpers.js'
import type { AuPocFinding, AuPocRule, AuPocRuleContext } from './types.js'

const RULE_METADATA: RuleMetadata = {
  id: 'au-acl-misleading-ai-refund-cues',
  version: '1.0.0',
  sourceCitation:
    'Australian Consumer Law (Competition and Consumer Act 2010 (Cth) Sch 2, ss 18, 29, consumer guarantees); ACCC 2026–27 Priorities',
  sourceEffectiveDate: '2026-01-01',
  jurisdiction: 'AU',
  exclusions: [
    'Does not assess whether the operator holds objective substantiation or how an ordinary consumer would interpret full context.',
    'Australian Consumer Law applies with a $0 turnover threshold (no small-business exemption).',
  ],
  evidenceBoundary:
    'Matches explicit absolute AI outcome claims, blanket no-refund wording, and buried auto-renewal text in rendered DOM copy; cannot evaluate off-page agreements or actual customer refund handling.',
}

interface ClaimCuePattern {
  category: 'exaggerated_ai_claim' | 'no_refund_cue' | 'hidden_auto_renewal_cue'
  pattern: RegExp
}

const ACL_CUE_PATTERNS: readonly ClaimCuePattern[] = [
  {
    category: 'exaggerated_ai_claim',
    pattern: /\b100%\s+guaranteed\b|\bzero\s+risk\b|\binstant\s+regulator\s+approval\b|\bnever\s+worry\s+about\s+audits\b/gi,
  },
  {
    category: 'no_refund_cue',
    pattern: /\bno\s+refunds?\s+under\s+any\s+circumstances\b|\ball\s+sales\s+strictly\s+final\b/gi,
  },
  {
    category: 'hidden_auto_renewal_cue',
    pattern: /\bautomatic\b[^.]{0,80}\b(?:renewal|auto-?renew)\b|\bunless\s+cancelled\s+by\s+certified\s+postal\s+mail\b/gi,
  },
]

interface MatchedCue {
  category: ClaimCuePattern['category']
  matchedText: string
  excerpt: string
}

function scanDomForAclCues(text: string): MatchedCue[] {
  const cues: MatchedCue[] = []
  for (const { category, pattern } of ACL_CUE_PATTERNS) {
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

export const aclClaimsRule: AuPocRule = {
  metadata: RULE_METADATA,
  evaluate(context: AuPocRuleContext): AuPocFinding[] {
    const { evidence } = context
    const sourceText = evidence.domText ?? ''
    if (!sourceText.trim()) return []

    const cues = scanDomForAclCues(sourceText)
    if (cues.length === 0) return []

    const categories = Array.from(new Set(cues.map((c) => c.category))).sort((a, b) =>
      a.localeCompare(b)
    )
    const rawSnippet = cues.map((c) => `[${c.category}] ${c.matchedText}`).join(' | ')

    return [
      buildRedactedFinding({
        rule: RULE_METADATA,
        classification: 'observed_fact',
        severity: 'high',
        title: 'Exaggerated AI guarantee, no-refund, or auto-renewal cues observed (ACL signal)',
        summary:
          `Observed ${cues.length} Australian Consumer Law claim/subscription cue(s) (${categories.join(', ')}) in rendered page text. ` +
          'Under ACL (Competition and Consumer Act 2010 Sch 2, $0 turnover threshold), absolute guarantees, blanket no-refund statements, and restrictive renewal conditions warrant human review.',
        rawSnippet,
        rawEvidence: {
          categories,
          matchedCues: cues,
        },
        location: evidence.finalUrl ?? evidence.targetUrl,
        ...getAuthoritativeRuleScoring(RULE_METADATA.id),
        redactor: context.redactor,
        redactionContext: context.redactionContext,
      }),
    ]
  },
}
