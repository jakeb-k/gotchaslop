import type { JurisdictionProfile } from '../../contracts.js'
import type { AuPocRule } from '../au-poc/types.js'
import { axeTriageRule, createAxeTriageRule } from './axe-triage-rule.js'
import { createHeadersCorsRule, headersCorsRule } from './headers-cors-rule.js'

export { createHeadersCorsRule, headersCorsRule } from './headers-cors-rule.js'
export { createAxeTriageRule, axeTriageRule } from './axe-triage-rule.js'

export function createSharedRuntimeRules(
  jurisdiction: JurisdictionProfile = 'AU'
): readonly AuPocRule[] {
  return [createHeadersCorsRule(jurisdiction), createAxeTriageRule(jurisdiction)]
}

export const SHARED_RUNTIME_RULES: readonly AuPocRule[] = [headersCorsRule, axeTriageRule]
