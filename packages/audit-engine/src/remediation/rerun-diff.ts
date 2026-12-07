import type { FindingClassification, FindingSeverity } from '../contracts.js'

export interface DiffableFinding {
  id?: string
  findingKey?: string
  ruleId?: string
  rule?: { id: string }
  classification: FindingClassification | string
  severity?: FindingSeverity | string
  title: string
  summary?: string
  location?: string | null
  secretFingerprintHmac?: string | null
  secretFingerprints?: readonly string[]
  redactedEvidence?: Record<string, unknown>
}

export interface RerunDiffFindingSummary {
  findingKey: string
  id: string
  ruleId: string
  classification: FindingClassification | string
  severity: FindingSeverity | string
  title: string
  location: string | null
  secretFingerprintHmac: string | null
  secretFingerprints: string[]
  rotationAttested: boolean
}

export interface ComputeRerunDiffInput {
  predecessorFindings: readonly DiffableFinding[]
  currentFindings: readonly DiffableFinding[]
  attestedFingerprints?: ReadonlySet<string> | readonly string[]
}

export interface RerunDiffResult {
  resolved: RerunDiffFindingSummary[]
  persisting: RerunDiffFindingSummary[]
  regressed: RerunDiffFindingSummary[]
  rotationRequired: RerunDiffFindingSummary[]
  resolvedCount: number
  persistingCount: number
  regressedCount: number
  rotationRequiredCount: number
  isDeterministicMatch: boolean
}

function extractRuleId(finding: DiffableFinding): string {
  if (finding.rule?.id) return finding.rule.id
  if (typeof finding.ruleId === 'string' && finding.ruleId.length > 0) return finding.ruleId
  return 'unknown-rule'
}

function extractLocation(finding: DiffableFinding): string | null {
  if (typeof finding.location === 'string' && finding.location.trim().length > 0) {
    return finding.location.trim()
  }
  const evLoc = finding.redactedEvidence?.location
  if (typeof evLoc === 'string' && evLoc.trim().length > 0) {
    return evLoc.trim()
  }
  return null
}

function resolveFindingKey(finding: DiffableFinding, ruleId: string, location: string | null): string {
  if (typeof finding.findingKey === 'string' && finding.findingKey.trim().length > 0) {
    return finding.findingKey.trim()
  }
  const evKey = finding.redactedEvidence?.findingKey
  if (typeof evKey === 'string' && evKey.trim().length > 0) {
    return evKey.trim()
  }
  if (typeof finding.id === 'string' && finding.id.startsWith(`${ruleId}:`)) {
    return finding.id
  }
  return `${ruleId}|${location ?? ''}|${finding.classification}`
}

function collectFingerprints(finding: DiffableFinding): string[] {
  const unique = new Set<string>()
  if (typeof finding.secretFingerprintHmac === 'string' && finding.secretFingerprintHmac.length > 0) {
    unique.add(finding.secretFingerprintHmac)
  }
  for (const fp of finding.secretFingerprints ?? []) {
    if (typeof fp === 'string' && fp.length > 0) unique.add(fp)
  }
  const evList = finding.redactedEvidence?.secretFingerprints
  if (Array.isArray(evList)) {
    for (const fp of evList) {
      if (typeof fp === 'string' && fp.length > 0) unique.add(fp)
    }
  }
  return Array.from(unique).sort((a, b) => a.localeCompare(b))
}

function toSummary(
  finding: DiffableFinding,
  attestedSet: ReadonlySet<string>
): RerunDiffFindingSummary {
  const ruleId = extractRuleId(finding)
  const location = extractLocation(finding)
  const findingKey = resolveFindingKey(finding, ruleId, location)
  const secretFingerprints = collectFingerprints(finding)
  const rotationAttested =
    secretFingerprints.length > 0 && secretFingerprints.every((fp) => attestedSet.has(fp))

  return {
    findingKey,
    id: finding.id ?? findingKey,
    ruleId,
    classification: finding.classification,
    severity: finding.severity ?? 'info',
    title: finding.title,
    location,
    secretFingerprintHmac: secretFingerprints[0] ?? null,
    secretFingerprints,
    rotationAttested,
  }
}

function indexByFindingKey(
  findings: readonly DiffableFinding[],
  attestedSet: ReadonlySet<string>
): Map<string, RerunDiffFindingSummary> {
  const map = new Map<string, RerunDiffFindingSummary>()
  for (const finding of findings) {
    const summary = toSummary(finding, attestedSet)
    if (!map.has(summary.findingKey)) {
      map.set(summary.findingKey, summary)
    }
  }
  return map
}

function sortByKey(items: RerunDiffFindingSummary[]): RerunDiffFindingSummary[] {
  return [...items].sort((a, b) => a.findingKey.localeCompare(b.findingKey))
}

function classifyPredecessorFindings(
  predecessorMap: ReadonlyMap<string, RerunDiffFindingSummary>,
  currentMap: ReadonlyMap<string, RerunDiffFindingSummary>,
  rotationMap: Map<string, RerunDiffFindingSummary>
) {
  const resolved: RerunDiffFindingSummary[] = []
  const persisting: RerunDiffFindingSummary[] = []
  let absentUnattestedCount = 0

  for (const [key, prev] of predecessorMap.entries()) {
    const curr = currentMap.get(key)
    if (curr) {
      persisting.push(curr)
      if (curr.secretFingerprints.length > 0 && !curr.rotationAttested) {
        rotationMap.set(key, curr)
      }
      continue
    }

    if (prev.secretFingerprints.length > 0 && !prev.rotationAttested) {
      rotationMap.set(key, prev)
      absentUnattestedCount += 1
      continue
    }

    resolved.push(prev)
  }

  return { resolved, persisting, absentUnattestedCount }
}

function collectRegressions(
  predecessorMap: ReadonlyMap<string, RerunDiffFindingSummary>,
  currentMap: ReadonlyMap<string, RerunDiffFindingSummary>,
  rotationMap: Map<string, RerunDiffFindingSummary>
): RerunDiffFindingSummary[] {
  const regressed: RerunDiffFindingSummary[] = []
  for (const [key, curr] of currentMap.entries()) {
    if (predecessorMap.has(key)) continue
    if (curr.classification !== 'not_assessed') {
      regressed.push(curr)
    }
    if (curr.secretFingerprints.length > 0 && !curr.rotationAttested) {
      rotationMap.set(key, curr)
    }
  }
  return regressed
}

/**
 * Pure deterministic rerun diff engine (Contracts C09 & K12).
 * Leaked secrets remain in `rotationRequired` until BOTH `attestedFingerprints`
 * confirms rotation AND the current scan confirms absence of that finding.
 */
export function computeRerunDiff(input: ComputeRerunDiffInput): RerunDiffResult {
  const attestedSet =
    input.attestedFingerprints instanceof Set
      ? input.attestedFingerprints
      : new Set(input.attestedFingerprints ?? [])

  const predecessorMap = indexByFindingKey(input.predecessorFindings, attestedSet)
  const currentMap = indexByFindingKey(input.currentFindings, attestedSet)
  const rotationMap = new Map<string, RerunDiffFindingSummary>()

  const { resolved, persisting, absentUnattestedCount } = classifyPredecessorFindings(
    predecessorMap,
    currentMap,
    rotationMap
  )
  const regressed = collectRegressions(predecessorMap, currentMap, rotationMap)

  const sortedResolved = sortByKey(resolved)
  const sortedPersisting = sortByKey(persisting)
  const sortedRegressed = sortByKey(regressed)
  const sortedRotation = sortByKey(Array.from(rotationMap.values()))

  return {
    resolved: sortedResolved,
    persisting: sortedPersisting,
    regressed: sortedRegressed,
    rotationRequired: sortedRotation,
    resolvedCount: sortedResolved.length,
    persistingCount: sortedPersisting.length,
    regressedCount: sortedRegressed.length,
    rotationRequiredCount: sortedRotation.length,
    isDeterministicMatch:
      sortedResolved.length === 0 &&
      sortedRegressed.length === 0 &&
      absentUnattestedCount === 0,
  }
}
