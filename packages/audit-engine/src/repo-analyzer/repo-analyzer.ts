import { createHash } from 'node:crypto'
import type { AuditFinding, FindingSeverity } from '../contracts.js'
import { computeSecretFingerprint, maskSecret, Redactor, type RedactionContext } from '../redactor/index.js'
import { assertNoBannedLegalFinalityWording } from '../rules/au-poc/wording-guard.js'
import { detectRepoPlatform } from './platform-detector.js'
import { loadRepoFilesFromPath, normalizeRepoFiles } from './repo-tree-loader.js'
import { runStaticRepoChecks } from './static-checks.js'
import type { RawRepoFinding, RepoAnalysisInput, RepoAnalysisResult, RepoFileEntry } from './types.js'

const ANALYZER_VERSION = 'repo-analyzer/1.0.0'

const SEVERITY_RANK: Record<FindingSeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
}

function resolveInputFiles(input: RepoAnalysisInput): RepoFileEntry[] {
  if (input.files) {
    return normalizeRepoFiles(input.files)
  }
  if (input.localRepoPath) {
    return loadRepoFilesFromPath(input.localRepoPath)
  }
  throw new Error('analyzeRepository requires either files or localRepoPath.')
}

function scrubExtraLiterals(
  input: string,
  literals: readonly string[],
  context: RedactionContext
): { text: string; fingerprints: string[] } {
  let text = input
  const fingerprints: string[] = []
  const sortedLiterals = Array.from(new Set(literals)).sort(
    (a, b) => b.length - a.length || a.localeCompare(b)
  )
  for (const literal of sortedLiterals) {
    if (!literal || !text.includes(literal)) continue
    text = text.split(literal).join(maskSecret(literal))
    fingerprints.push(computeSecretFingerprint(literal, context.targetId, context.serverKey))
  }
  return { text, fingerprints }
}

function redactField(
  value: string,
  redactor: Redactor,
  context: RedactionContext,
  extraLiterals: readonly string[] = []
): { text: string; fingerprints: string[] } {
  const first = redactor.redactString(value, context)
  if (extraLiterals.length === 0) {
    return {
      text: first.text,
      fingerprints: first.matches.map((m) => m.fingerprintHmac),
    }
  }
  const second = scrubExtraLiterals(first.text, extraLiterals, context)
  return {
    text: second.text,
    fingerprints: [...first.matches.map((m) => m.fingerprintHmac), ...second.fingerprints],
  }
}

function buildRedactedRepoFinding(
  raw: RawRepoFinding,
  redactor: Redactor,
  context: RedactionContext
): { finding: AuditFinding; redactionHits: number } {
  const extraLiterals = raw.extraSecretLiterals ?? []
  const titleRes = redactField(raw.title, redactor, context)
  const summaryRes = redactField(raw.summary, redactor, context)
  const snippetRes = redactField(raw.rawSnippet, redactor, context, extraLiterals)
  const locationRes = redactField(raw.location, redactor, context)

  const fingerprints = Array.from(
    new Set([
      ...titleRes.fingerprints,
      ...summaryRes.fingerprints,
      ...snippetRes.fingerprints,
      ...locationRes.fingerprints,
    ])
  ).sort((a, b) => a.localeCompare(b))

  const idDigest = createHash('sha256')
    .update(`${raw.rule.id}|${locationRes.text}|${titleRes.text}|${snippetRes.text}`)
    .digest('hex')
    .slice(0, 16)

  const finding: AuditFinding = {
    id: `${raw.rule.id}:${idDigest}`,
    rule: raw.rule,
    classification: raw.classification,
    severity: raw.severity,
    title: titleRes.text,
    summary: summaryRes.text,
    evidenceSnippet: snippetRes.text,
    location: locationRes.text,
    confidenceLevel: raw.confidenceLevel,
    regressionRiskTier: raw.regressionRiskTier,
    ...(fingerprints.length > 0 ? { secretFingerprints: fingerprints } : {}),
  }

  const redactionHits =
    titleRes.fingerprints.length +
    summaryRes.fingerprints.length +
    snippetRes.fingerprints.length +
    locationRes.fingerprints.length

  return { finding, redactionHits }
}

function compareFindings(a: AuditFinding, b: AuditFinding): number {
  const rankDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]
  if (rankDiff !== 0) return rankDiff
  const ruleDiff = a.rule.id.localeCompare(b.rule.id)
  if (ruleDiff !== 0) return ruleDiff
  const locDiff = (a.location ?? '').localeCompare(b.location ?? '')
  if (locDiff !== 0) return locDiff
  const titleDiff = a.title.localeCompare(b.title)
  if (titleDiff !== 0) return titleDiff
  return a.id.localeCompare(b.id)
}

/**
 * Pure, stateless multi-platform static repository analyzer.
 * Redacts all secret snippets before output, sorts findings deterministically,
 * and enforces zero banned legal-finality wording.
 */
export function analyzeRepository(input: RepoAnalysisInput): RepoAnalysisResult {
  if (!input.targetId) {
    throw new Error('analyzeRepository requires a non-empty targetId.')
  }
  if (!input.serverKey) {
    throw new Error('analyzeRepository requires a non-empty serverKey for HMAC redaction.')
  }

  const jurisdiction = input.jurisdiction ?? 'AU'
  const files = resolveInputFiles(input)
  const platform = detectRepoPlatform(files)
  const rawFindings = runStaticRepoChecks(files, platform, jurisdiction)

  const redactor = new Redactor()
  const context: RedactionContext = { targetId: input.targetId, serverKey: input.serverKey }

  let redactedSecretCount = 0
  const findings = rawFindings
    .map((raw) => {
      const result = buildRedactedRepoFinding(raw, redactor, context)
      redactedSecretCount += result.redactionHits
      return result.finding
    })
    .sort(compareFindings)

  assertNoBannedLegalFinalityWording(findings)

  return {
    targetId: input.targetId,
    jurisdiction,
    platform,
    findings,
    redactedSecretCount,
    scannedFileCount: files.length,
    analyzerVersion: ANALYZER_VERSION,
  }
}
