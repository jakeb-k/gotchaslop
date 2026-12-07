import type { RuleMetadata } from '../../contracts.js'
import { getAuthoritativeRuleScoring } from '../../rule-scoring-defaults.js'
import { buildRedactedFinding } from './helpers.js'
import type { AuPocFinding, AuPocRule, AuPocRuleContext } from './types.js'

const RULE_METADATA: RuleMetadata = {
  id: 'au-repo-checks-not-assessed',
  version: '1.0.0',
  sourceCitation:
    'GotchaSlop C06/C07 Assessment Scope Boundary (Supabase RLS, tracked .env, Stripe constructEvent)',
  sourceEffectiveDate: '2026-12-01',
  jurisdiction: 'AU',
  exclusions: [
    'Emitted only when repository static analysis has not been connected or executed.',
  ],
  evidenceBoundary:
    'Runtime browser inspection only; static repository checks (Supabase RLS migrations, tracked .env secrets, and Stripe webhook constructEvent raw-body checks) were not assessed.',
}

const SKIPPED_STATIC_CHECKS = [
  'Supabase RLS migrations (ENABLE ROW LEVEL SECURITY)',
  'Tracked .env files and .gitignore hygiene',
  'Stripe webhook constructEvent raw-body signature verification',
]

export const repoNotAssessedRule: AuPocRule = {
  metadata: RULE_METADATA,
  evaluate(context: AuPocRuleContext): AuPocFinding[] {
    if (context.repoConnected) {
      return []
    }

    const snippet = `Repository not connected; skipped static checks: ${SKIPPED_STATIC_CHECKS.join('; ')}`

    return [
      buildRedactedFinding({
        rule: RULE_METADATA,
        classification: 'not_assessed',
        severity: 'info',
        title: 'Static repository security checks not assessed (no repository connected)',
        summary:
          'This scan inspected only runtime browser artifacts. Static checks for Supabase RLS policies, tracked .env files, and Stripe webhook constructEvent signature verification were not assessed because no repository is connected.',
        rawSnippet: snippet,
        rawEvidence: {
          repoConnected: false,
          notAssessedChecks: SKIPPED_STATIC_CHECKS,
        },
        location: context.evidence.finalUrl ?? context.evidence.targetUrl,
        ...getAuthoritativeRuleScoring(RULE_METADATA.id),
        redactor: context.redactor,
        redactionContext: context.redactionContext,
      }),
    ]
  },
}
