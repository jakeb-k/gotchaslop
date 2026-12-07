import type { AxeFinding } from '../../collector/types.js'
import type { FindingSeverity, JurisdictionProfile, RuleMetadata } from '../../contracts.js'
import { getAuthoritativeRuleScoring } from '../../rule-scoring-defaults.js'
import { buildRedactedFinding, truncateRedactedText } from '../au-poc/helpers.js'
import type { AuPocFinding, AuPocRule, AuPocRuleContext } from '../au-poc/types.js'

const IMPACT_SEVERITY_MAP: Record<string, FindingSeverity> = {
  critical: 'critical',
  serious: 'high',
  moderate: 'medium',
  minor: 'low',
}

function buildMetadata(jurisdiction: JurisdictionProfile): RuleMetadata {
  return {
    id: 'runtime-a11y-axe-triage',
    version: '1.0.0',
    sourceCitation: 'Deque axe-core Technical Accessibility Engine (WCAG 2.x technical ruleset)',
    sourceEffectiveDate: '2026-01-01',
    jurisdiction,
    exclusions: [
      'Technical axe-core triage covers automated DOM accessibility checks only and does not establish WCAG, ADA, or DDA legal conformance.',
      'Requires manual keyboard, screen-reader, and cognitive accessibility verification beyond automated checks.',
    ],
    evidenceBoundary:
      'Converts automated axe-core findings collected on the single loaded page state into technical triage signals; cannot evaluate multi-step interactive workflows or assistive-technology semantics.',
  }
}

function mapImpactToSeverity(impact: string | null): FindingSeverity {
  if (!impact) return 'info'
  return IMPACT_SEVERITY_MAP[impact.toLowerCase()] ?? 'info'
}

function buildAxeTriageFinding(
  axe: AxeFinding,
  metadata: RuleMetadata,
  context: AuPocRuleContext
): AuPocFinding {
  const { evidence } = context
  const severity = mapImpactToSeverity(axe.impact)
  const impactLabel = axe.impact ?? 'unrated'
  const sortedNodes = [...axe.nodes].sort((a, b) =>
    `${a.target.join(' ')}|${a.html}`.localeCompare(`${b.target.join(' ')}|${b.html}`)
  )
  const selectors = sortedNodes
    .map((node) => node.target.join(' '))
    .filter((selector) => selector.length > 0)
  const snippetTargets = selectors.length > 0 ? selectors.slice(0, 5).join(', ') : 'document'

  return buildRedactedFinding({
    rule: metadata,
    classification: 'observed_fact',
    severity,
    title: `axe-core technical triage: ${axe.help} [${axe.id}]`,
    summary:
      `Automated axe-core technical triage detected ${sortedNodes.length} element(s) for rule "${axe.id}" ` +
      `(impact: ${impactLabel}). This automated triage covers technical DOM accessibility defects only, ` +
      'requires manual verification, and does not establish WCAG or ADA legal conformance.',
    rawSnippet: truncateRedactedText(
      `[${axe.id}] impact=${impactLabel}; selectors: ${snippetTargets}`,
      240
    ),
    rawEvidence: {
      axeRuleId: axe.id,
      impact: axe.impact,
      description: axe.description,
      help: axe.help,
      helpUrl: axe.helpUrl,
      tags: [...axe.tags].sort((a, b) => a.localeCompare(b)),
      nodeCount: sortedNodes.length,
      selectors,
      nodes: sortedNodes.map((node) => ({
        target: node.target,
        html: truncateRedactedText(node.html, 200),
        ...(node.failureSummary ? { failureSummary: truncateRedactedText(node.failureSummary, 200) } : {}),
      })),
    },
    location: evidence.finalUrl ?? evidence.targetUrl,
    ...getAuthoritativeRuleScoring(metadata.id),
    redactor: context.redactor,
    redactionContext: context.redactionContext,
  })
}

export function createAxeTriageRule(jurisdiction: JurisdictionProfile = 'AU'): AuPocRule {
  const metadata = buildMetadata(jurisdiction)

  return {
    metadata,
    evaluate(context: AuPocRuleContext): AuPocFinding[] {
      const sortedAxe = [...context.evidence.axeFindings].sort((a, b) => a.id.localeCompare(b.id))
      return sortedAxe.map((axe) => buildAxeTriageFinding(axe, metadata, context))
    },
  }
}

export const axeTriageRule: AuPocRule = createAxeTriageRule('AU')
