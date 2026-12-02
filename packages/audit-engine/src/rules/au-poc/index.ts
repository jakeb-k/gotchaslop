import { aclClaimsRule } from './acl-claims-rule.js'
import { clientSecretRule } from './client-secret-rule.js'
import { repoNotAssessedRule } from './repo-not-assessed-rule.js'
import { spamActRule } from './spam-act-rule.js'
import { storageCookieRule } from './storage-cookie-rule.js'
import { trackerPrivacyRule } from './tracker-privacy-rule.js'
import type { AuPocRule } from './types.js'

export type { AuPocFinding, AuPocRule, AuPocRuleContext } from './types.js'
export {
  BANNED_LEGAL_FINALITY_PATTERNS,
  assertNoBannedLegalFinalityWording,
  findBannedLegalFinalityWording,
  type WordingViolation,
} from './wording-guard.js'
export { clientSecretRule } from './client-secret-rule.js'
export { storageCookieRule } from './storage-cookie-rule.js'
export { trackerPrivacyRule } from './tracker-privacy-rule.js'
export { aclClaimsRule } from './acl-claims-rule.js'
export { spamActRule } from './spam-act-rule.js'
export { repoNotAssessedRule } from './repo-not-assessed-rule.js'

export const AU_POC_RULES: readonly AuPocRule[] = [
  clientSecretRule,
  storageCookieRule,
  trackerPrivacyRule,
  aclClaimsRule,
  spamActRule,
  repoNotAssessedRule,
]
