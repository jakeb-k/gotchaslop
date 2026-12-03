import { randomUUID } from 'node:crypto'
import type { AuditFinding } from '@gotchaslop/audit-engine'
import { Redactor } from '@gotchaslop/audit-engine/redactor'

export interface PersistedFindingRecord {
  id: string
  workspaceId: string
  scanExecutionId: string
  ruleId: string
  ruleVersion: string
  classification: string
  severity: string
  title: string
  summary: string
  redactedEvidence: Record<string, unknown>
  secretFingerprintHmac: string | null
}

export interface PersistedArtifactRefRecord {
  id: string
  workspaceId: string
  scanExecutionId: string
  kind: string
  storageKey: string
  contentType: string
  byteSize: number
  sha256: string
}

export interface FindingPersistenceRepository {
  insertFindings(records: readonly PersistedFindingRecord[]): Promise<void>
  insertArtifactRef(record: PersistedArtifactRefRecord): Promise<void>
}

export class LucidFindingPersistenceRepository implements FindingPersistenceRepository {
  async insertFindings(records: readonly PersistedFindingRecord[]): Promise<void> {
    if (records.length === 0) {
      return
    }
    const { default: Finding } = await import('#models/finding')
    await Finding.createMany(
      records.map((item) => ({
        id: item.id,
        workspaceId: item.workspaceId,
        scanExecutionId: item.scanExecutionId,
        ruleId: item.ruleId,
        ruleVersion: item.ruleVersion,
        classification: item.classification,
        severity: item.severity,
        title: item.title,
        summary: item.summary,
        redactedEvidence: item.redactedEvidence,
        secretFingerprintHmac: item.secretFingerprintHmac,
      }))
    )
  }

  async insertArtifactRef(record: PersistedArtifactRefRecord): Promise<void> {
    const { default: ArtifactRef } = await import('#models/artifact_ref')
    await ArtifactRef.create({
      id: record.id,
      workspaceId: record.workspaceId,
      scanExecutionId: record.scanExecutionId,
      kind: record.kind,
      storageKey: record.storageKey,
      contentType: record.contentType,
      byteSize: record.byteSize,
      sha256: record.sha256,
    })
  }
}

export class InMemoryFindingPersistenceRepository implements FindingPersistenceRepository {
  readonly findings: PersistedFindingRecord[] = []
  readonly artifactRefs: PersistedArtifactRefRecord[] = []

  async insertFindings(records: readonly PersistedFindingRecord[]): Promise<void> {
    this.findings.push(...records)
  }

  async insertArtifactRef(record: PersistedArtifactRefRecord): Promise<void> {
    this.artifactRefs.push(record)
  }
}

export type PersistableAuditFinding = AuditFinding & {
  redactedEvidence?: Record<string, unknown>
  secretFingerprintHmac?: string | null
}

export interface PersistFindingsInput {
  workspaceId: string
  scanExecutionId: string
  targetId: string
  findings: readonly PersistableAuditFinding[]
  redactionServerKey?: string
}

const MAX_FINDING_TITLE_LENGTH = 255

function resolveServerKey(explicitKey?: string): string {
  const key = explicitKey ?? process.env.REDACTION_HMAC_KEY ?? process.env.APP_KEY
  if (!key) {
    throw new Error('Missing redaction HMAC key: provide redactionServerKey or APP_KEY.')
  }
  return key
}

/**
 * Scrubs finding titles, summaries, and evidence snippets with Redactor before
 * persisting into PostgreSQL `findings` (Contract C05).
 */
export class FindingPersistenceService {
  constructor(
    private readonly repository: FindingPersistenceRepository = new LucidFindingPersistenceRepository(),
    private readonly redactor: Redactor = new Redactor()
  ) {}

  async persistFindings(input: PersistFindingsInput): Promise<PersistedFindingRecord[]> {
    const context = {
      targetId: input.targetId,
      serverKey: resolveServerKey(input.redactionServerKey),
    }

    const records: PersistedFindingRecord[] = input.findings.map((finding) => {
      const titleResult = this.redactor.redactString(finding.title, context)
      const summaryResult = this.redactor.redactString(finding.summary, context)
      const evidenceResult = this.redactor.redactPayload(
        {
          evidenceSnippet: finding.evidenceSnippet,
          location: finding.location ?? null,
          confidenceLevel: finding.confidenceLevel,
          regressionRiskTier: finding.regressionRiskTier,
        },
        context
      )
      const ruleEvidenceResult = finding.redactedEvidence
        ? this.redactor.redactPayload(finding.redactedEvidence, context)
        : null

      const allMatches = [
        ...titleResult.matches,
        ...summaryResult.matches,
        ...evidenceResult.matches,
        ...(ruleEvidenceResult?.matches ?? []),
      ]
      const secretFingerprints = Array.from(
        new Set(
          [
            ...(finding.secretFingerprints ?? []),
            ...(finding.secretFingerprintHmac ? [finding.secretFingerprintHmac] : []),
            ...allMatches.map((match) => match.fingerprintHmac),
          ].filter(Boolean)
        )
      )
      const fingerprint = secretFingerprints[0] ?? null

      return {
        id: randomUUID(),
        workspaceId: input.workspaceId,
        scanExecutionId: input.scanExecutionId,
        ruleId: finding.rule.id,
        ruleVersion: finding.rule.version,
        classification: finding.classification,
        severity: finding.severity,
        title: titleResult.text.slice(0, MAX_FINDING_TITLE_LENGTH),
        summary: summaryResult.text,
        redactedEvidence: {
          ...evidenceResult.data,
          ...(ruleEvidenceResult ? { redactedEvidence: ruleEvidenceResult.data } : {}),
          findingKey: finding.id,
          rule: {
            id: finding.rule.id,
            version: finding.rule.version,
            sourceCitation: finding.rule.sourceCitation,
            sourceEffectiveDate: finding.rule.sourceEffectiveDate,
            jurisdiction: finding.rule.jurisdiction,
            exclusions: [...finding.rule.exclusions],
            evidenceBoundary: finding.rule.evidenceBoundary,
          },
          secretFingerprints,
          secretMatches: allMatches,
        },
        secretFingerprintHmac: fingerprint,
      }
    })

    await this.repository.insertFindings(records)
    return records
  }

  async recordArtifactRef(
    record: Omit<PersistedArtifactRefRecord, 'id'>
  ): Promise<PersistedArtifactRefRecord> {
    const entry: PersistedArtifactRefRecord = {
      id: randomUUID(),
      ...record,
    }
    await this.repository.insertArtifactRef(entry)
    return entry
  }
}
