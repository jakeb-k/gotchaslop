import type { ConfidenceLevel, RegressionRiskTier } from './contracts.js'

export interface RuleScoringDefaults {
  confidenceLevel: ConfidenceLevel
  regressionRiskTier: RegressionRiskTier
  requiresKeyRotation: boolean
  rationale: string
}

/**
 * Single authoritative scoring profile table shared by both rule emitters
 * and the remediation scorer so confidenceLevel and regressionRiskTier never drift.
 */
export const AUTHORITATIVE_RULE_PROFILES = new Map<string, RuleScoringDefaults>([
  [
    'repo-tracked-env-secrets',
    {
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'low_deterministic',
      requiresKeyRotation: true,
      rationale:
        'Tracked .env files are detected deterministically in the git tree. Deleting the tracked blob and ignoring .env is low-risk, but mandatory key rotation is required before considering exposed credentials resolved.',
    },
  ],
  [
    'repo-gitignore-missing-env',
    {
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'low_deterministic',
      requiresKeyRotation: false,
      rationale:
        'Missing .env patterns in .gitignore are detected deterministically; adding .env entries does not alter runtime behavior.',
    },
  ],
  [
    'repo-dynamic-google-fonts',
    {
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'low_deterministic',
      requiresKeyRotation: false,
      rationale:
        'External fonts.googleapis.com references are matched deterministically and can be replaced with self-hosted font packages with low regression risk.',
    },
  ],
  [
    'repo-missing-safe-security-headers',
    {
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'low_deterministic',
      requiresKeyRotation: false,
      rationale:
        'Missing X-Content-Type-Options: nosniff and Referrer-Policy defaults are deterministic and preserve builder preview iframes when X-Frame-Options: DENY is omitted.',
    },
  ],
  [
    'repo-unsafe-x-frame-options-deny',
    {
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'low_deterministic',
      requiresKeyRotation: false,
      rationale:
        'X-Frame-Options: DENY is matched deterministically in header config on preview-enabled builders and can be replaced safely with iframe-compatible defaults.',
    },
  ],
  [
    'repo-supabase-rls-missing',
    {
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'high_draft_manual',
      requiresKeyRotation: false,
      rationale:
        'Missing ENABLE ROW LEVEL SECURITY is detected deterministically in SQL migrations, but adding RLS without verified role policies can break live queries; Draft PR and manual testing required.',
    },
  ],
  [
    'repo-supabase-rls-permissive-policy',
    {
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'high_draft_manual',
      requiresKeyRotation: false,
      rationale:
        'Unrestricted USING (true) / WITH CHECK (true) policies are detected deterministically, and tightening RLS predicates can break user access if roles are mis-scoped; Draft PR and manual verification required.',
    },
  ],
  [
    'repo-firebase-open-rules',
    {
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'high_draft_manual',
      requiresKeyRotation: false,
      rationale:
        'Open firestore.rules expressions are detected deterministically, but narrowing Firestore rules can lock out legitimate reads/writes; Draft PR and manual testing required.',
    },
  ],
  [
    'repo-stripe-construct-event-raw-body',
    {
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'medium_assisted',
      requiresKeyRotation: false,
      rationale:
        'JSON-parsed Stripe webhook payloads are detected deterministically; switching the webhook route to raw body bytes is assisted-risk and should be verified against sibling JSON routes.',
    },
  ],
  [
    'au-sec-client-secret-leak',
    {
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'high_draft_manual',
      requiresKeyRotation: true,
      rationale:
        'Client-exposed secrets or public source maps require server-side refactoring and mandatory key rotation before considering the leak resolved; Draft PR and manual verification required.',
    },
  ],
  [
    'au-sec-storage-cookie-hygiene',
    {
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'high_draft_manual',
      requiresKeyRotation: false,
      rationale:
        'Auth/session storage or cookie attribute rewrites affect login state and CSRF/session flows; Draft PR and manual verification required.',
    },
  ],
  [
    'runtime-a11y-axe-triage',
    {
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'medium_assisted',
      requiresKeyRotation: false,
      rationale:
        'axe-core DOM triage rules execute deterministically, while markup and contrast adjustments benefit from assisted visual and keyboard verification.',
    },
  ],
  [
    'au-priv-third-party-trackers-app1-app8',
    {
      confidenceLevel: 'medium_heuristic',
      regressionRiskTier: 'medium_assisted',
      requiresKeyRotation: false,
      rationale:
        'Third-party tracker/font signals rely on heuristic host/resource matching and conditional AUD $3M threshold review; adding a /privacy link or self-hosting fonts is medium-risk.',
    },
  ],
  [
    'us-ca-caloppa-privacy-policy',
    {
      confidenceLevel: 'medium_heuristic',
      regressionRiskTier: 'medium_assisted',
      requiresKeyRotation: false,
      rationale:
        'Missing privacy policy link detection uses DOM link heuristics; adding a /privacy route and footer link requires human review of actual data disclosures.',
    },
  ],
  [
    'us-ca-ccpa-cpra-trackers',
    {
      confidenceLevel: 'medium_heuristic',
      regressionRiskTier: 'medium_assisted',
      requiresKeyRotation: false,
      rationale:
        'CCPA/CPRA tracker cues use heuristic subresource matching and conditional USD $26.625M / 100k-consumer / 50%-revenue thresholds.',
    },
  ],
  [
    'au-acl-misleading-ai-refund-cues',
    {
      confidenceLevel: 'medium_heuristic',
      regressionRiskTier: 'high_draft_manual',
      requiresKeyRotation: false,
      rationale:
        'AI, pricing, and refund claim detection uses heuristic copy matching; marketing and legal wording changes require human review and cannot be auto-published without Draft approval.',
    },
  ],
  [
    'us-ftc-ai-claims',
    {
      confidenceLevel: 'medium_heuristic',
      regressionRiskTier: 'high_draft_manual',
      requiresKeyRotation: false,
      rationale:
        'FTC Section 5 AI and billing cue detection uses heuristic copy matching; substantiation and copy revisions require human review via Draft/manual workflow.',
    },
  ],
  [
    'au-spam-act-electronic-messaging',
    {
      confidenceLevel: 'low_contextual',
      regressionRiskTier: 'high_draft_manual',
      requiresKeyRotation: false,
      rationale:
        'Spam Act consent, sender identity, and unsubscribe processing cannot be determined from public DOM inspection and require manual operator confirmation.',
    },
  ],
  [
    'us-coppa-lead',
    {
      confidenceLevel: 'low_contextual',
      regressionRiskTier: 'high_draft_manual',
      requiresKeyRotation: false,
      rationale:
        'COPPA applicability depends on operator knowledge and target audience under age 13, requiring contextual human judgment.',
    },
  ],
  [
    'au-repo-checks-not-assessed',
    {
      confidenceLevel: 'low_contextual',
      regressionRiskTier: 'high_draft_manual',
      requiresKeyRotation: false,
      rationale:
        'Static repository checks were not assessed because no repository was connected; connect the repository before automating code fixes.',
    },
  ],
])

export function getAuthoritativeRuleScoring(ruleId: string): {
  confidenceLevel: ConfidenceLevel
  regressionRiskTier: RegressionRiskTier
} {
  const profile = AUTHORITATIVE_RULE_PROFILES.get(ruleId)
  if (!profile) {
    throw new Error(`Missing authoritative scoring profile for rule "${ruleId}".`)
  }
  return {
    confidenceLevel: profile.confidenceLevel,
    regressionRiskTier: profile.regressionRiskTier,
  }
}
