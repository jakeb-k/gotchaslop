import type { JurisdictionProfile } from '../../contracts.js'
import { Redactor } from '../../redactor/index.js'
import { assertValidRedactionContext, redactAndVerifyText } from '../redaction-helper.js'
import { assertNoBannedWordingText } from '../wording.js'
import type {
  BuildDisclosureChecklistInput,
  FactualDisclosureChecklist,
  FindingWithOptionalEvidence,
} from './types.js'

const CHECKLIST_DISCLAIMER =
  'Factual observation checklist for human or lawyer review only. This tool does NOT generate a privacy policy or provide legal advice.'

function extractObservedData(finding: FindingWithOptionalEvidence): string[] {
  const combined = `${finding.summary} ${finding.evidenceSnippet}`
  const items: string[] = []
  if (/email|signup|form/i.test(combined)) {
    items.push('Email or user signup form inputs observed in rendered HTML.')
  }
  if (/cookie/i.test(combined)) {
    items.push('Browser cookies observed during page load.')
  }
  if (/localStorage|sessionStorage/i.test(combined)) {
    items.push('Client-side Web Storage (localStorage / sessionStorage) entries observed.')
  }
  if (/personal[- ]data|pii/i.test(combined) && items.length === 0) {
    items.push('Personal data collection surface cues observed on the page.')
  }
  return items
}

function extractThirdPartyResources(finding: FindingWithOptionalEvidence): string[] {
  const items: string[] = []
  const urls = finding.evidenceSnippet.match(/https?:\/\/[^\s|)]+/gi) ?? []
  for (const url of urls) {
    items.push(`Third-party request observed: ${url}`)
  }
  if (
    items.length === 0 &&
    /fonts\.googleapis\.com/i.test(`${finding.summary} ${finding.evidenceSnippet}`)
  ) {
    items.push('External Google Fonts stylesheet (fonts.googleapis.com) observed.')
  }
  if (items.length === 0 && /tracker|pixel|third-party/i.test(finding.summary)) {
    items.push('Third-party scripts, pixels, or stylesheets observed in browser network log.')
  }
  return Array.from(new Set(items)).sort((a, b) => a.localeCompare(b))
}

function extractClaimsAndBilling(finding: FindingWithOptionalEvidence): string[] {
  const ruleId = finding.rule.id
  if (ruleId !== 'au-acl-misleading-ai-refund-cues' && ruleId !== 'us-ftc-ai-claims') {
    return []
  }
  const trimmed = finding.evidenceSnippet.trim()
  if (!trimmed) {
    return []
  }
  return [`Observed claim/billing cues: ${trimmed}`]
}

function buildThresholdsForJurisdiction(jurisdiction: JurisdictionProfile): string[] {
  switch (jurisdiction) {
    case 'AU':
      return [
        'Privacy Act 1988 (APP 1 & APP 8): AUD $3M annual turnover threshold applies (small businesses at or below AUD $3M are generally exempt unless a statutory exception applies).',
        'Australian Consumer Law (ACL) & Spam Act 2003: $0 turnover threshold (applies regardless of revenue size).',
      ]
    case 'US-Federal':
      return [
        'FTC Act Section 5: $0 revenue threshold (applies to all commercial operators).',
        'COPPA (16 C.F.R. Part 312): applies only when directed to children under 13 or with actual knowledge of under-13 personal data collection.',
      ]
    case 'US-CA':
      return [
        'CalOPPA & FTC Act Section 5: $0 revenue threshold.',
        'California CCPA/CPRA: applies only when meeting USD $26.625M annual gross revenue, 100k-consumer (100,000+) personal info threshold, or 50%-revenue from selling/sharing personal information.',
      ]
    default: {
      const exhaustive: never = jurisdiction
      throw new Error(`Unsupported jurisdiction profile: ${String(exhaustive)}`)
    }
  }
}

function buildVerificationQuestions(finding: FindingWithOptionalEvidence): string[] {
  const questions = [
    'Confirm which user fields, analytics, and third-party embeds are actually active in production.',
    'Confirm with a qualified lawyer or privacy advisor how your public disclosures should describe these practices.',
  ]
  if (finding.rule.jurisdiction === 'AU') {
    questions.push(
      'Confirm whether your annual turnover exceeds AUD $3M or whether any Privacy Act exception applies.'
    )
  } else if (finding.rule.jurisdiction === 'US-CA') {
    questions.push(
      'Confirm whether your business meets the CCPA/CPRA USD $26.625M, 100k-consumer, or 50%-revenue thresholds.'
    )
  }
  if (
    finding.rule.id === 'au-acl-misleading-ai-refund-cues' ||
    finding.rule.id === 'us-ftc-ai-claims'
  ) {
    questions.push(
      'Confirm objective evidence backing AI accuracy claims and review refund/renewal terms for accuracy.'
    )
  }
  return questions
}

function formatChecklistMarkdown(params: {
  disclaimer: string
  observedDataCollected: readonly string[]
  observedThirdPartyResources: readonly string[]
  observedClaimsAndBilling: readonly string[]
  jurisdictionThresholds: readonly string[]
  verificationQuestions: readonly string[]
}): string {
  const section = (heading: string, items: readonly string[]): string => {
    const lines =
      items.length > 0 ? items.map((i) => `- ${i}`) : ['- None observed for this finding.']
    return `### ${heading}\n${lines.join('\n')}`
  }
  return [
    `> ${params.disclaimer}`,
    '',
    section('Observed Data Collected', params.observedDataCollected),
    '',
    section('Observed Third-Party Trackers & Fonts', params.observedThirdPartyResources),
    '',
    section('Observed Refund, Pricing & AI Claims', params.observedClaimsAndBilling),
    '',
    section('Jurisdiction Thresholds to Confirm', params.jurisdictionThresholds),
    '',
    section('Human / Legal Review Questions', params.verificationQuestions),
  ].join('\n')
}

/**
 * Produces a factual disclosure checklist from observed finding evidence.
 * Explicitly avoids generating fake privacy policies or legal advice.
 */
export function buildFactualDisclosureChecklist(
  input: BuildDisclosureChecklistInput
): FactualDisclosureChecklist {
  assertValidRedactionContext(input.redactionContext, 'Checklist builder')
  const redactor = input.redactor ?? new Redactor()
  const extra = input.extraSecretLiterals ?? []
  const scrubList = (items: readonly string[]): string[] =>
    items.map(
      (item) =>
        redactAndVerifyText({
          input: item,
          redactor,
          context: input.redactionContext,
          extraLiterals: extra,
          callerLabel: 'Checklist builder redaction gate',
        }).text
    )

  const observedDataCollected = scrubList(extractObservedData(input.finding))
  const observedThirdPartyResources = scrubList(extractThirdPartyResources(input.finding))
  const observedClaimsAndBilling = scrubList(extractClaimsAndBilling(input.finding))
  const jurisdictionThresholds = buildThresholdsForJurisdiction(input.finding.rule.jurisdiction)
  const verificationQuestions = buildVerificationQuestions(input.finding)

  const checklistMarkdown = formatChecklistMarkdown({
    disclaimer: CHECKLIST_DISCLAIMER,
    observedDataCollected,
    observedThirdPartyResources,
    observedClaimsAndBilling,
    jurisdictionThresholds,
    verificationQuestions,
  })

  const authoredText = [
    CHECKLIST_DISCLAIMER,
    ...observedDataCollected,
    ...jurisdictionThresholds,
    ...verificationQuestions,
  ].join('\n')
  assertNoBannedWordingText(authoredText, `disclosure_checklist:${input.finding.rule.id}`)

  return {
    findingId: input.finding.id,
    ruleId: input.finding.rule.id,
    jurisdiction: input.finding.rule.jurisdiction,
    isPolicyGenerated: false,
    disclaimer: CHECKLIST_DISCLAIMER,
    observedDataCollected,
    observedThirdPartyResources,
    observedClaimsAndBilling,
    jurisdictionThresholds,
    verificationQuestions,
    checklistMarkdown,
  }
}
