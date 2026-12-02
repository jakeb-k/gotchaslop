import type { CollectedEvidence } from '../../collector/types.js'
import type { AuditFinding, RuleMetadata } from '../../contracts.js'
import type { Redactor, RedactionContext } from '../../redactor/index.js'

export interface AuPocRuleContext {
  evidence: CollectedEvidence
  redactionContext: RedactionContext
  privacyPageStatus?: number | null
  repoConnected?: boolean
  redactor: Redactor
}

export interface AuPocFinding extends AuditFinding {
  redactedEvidence: Record<string, unknown>
  secretFingerprintHmac: string | null
}

export interface AuPocRule {
  readonly metadata: RuleMetadata
  evaluate(context: AuPocRuleContext): AuPocFinding[]
}
