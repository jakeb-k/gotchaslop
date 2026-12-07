import { lookup as dnsLookupPromises } from 'node:dns/promises'
import type {
  JurisdictionAuditInput,
  JurisdictionAuditResult,
  JurisdictionProfile,
  RepoAnalysisInput,
  RepoAnalysisResult,
} from '@gotchaslop/audit-engine'
import type { CollectedEvidence, CollectorOptions } from '@gotchaslop/audit-engine/collector'
import type { SafeFetchOptions, SafeFetchResponse } from '@gotchaslop/audit-engine/network-guard'
import type { AuPocRunInput, AuPocRunResult } from '@gotchaslop/audit-engine/runner'
import type { ClaimedAuditJob } from '../drivers/queue_types.js'
import type { ArtifactStore } from '../storage/artifact_store.js'
import type {
  FindingPersistenceService,
  PersistableAuditFinding,
} from './finding_persistence_service.js'
import {
  type DnsLookupFn,
  mintDevShowcaseHarness,
  probePrivacyPageStatus,
} from './processor_probe_helpers.js'
import type { TerminalScanStatus } from './scan_completion_service.js'

export interface AuditJobProcessorResult {
  targetStatus: TerminalScanStatus
  countsByClassification: Record<string, number>
  countsBySeverity: Record<string, number>
  summaryExtra?: Record<string, unknown>
}

export type AuditJobProcessor = (job: ClaimedAuditJob) => Promise<AuditJobProcessorResult>

export interface DefaultAuditProcessorOptions {
  nodeEnv?: string
  redactionServerKey?: string
  repoPath?: string
  collectUrlFn?: (targetUrl: string, options?: CollectorOptions) => Promise<CollectedEvidence>
  safeFetchFn?: (url: string, options?: SafeFetchOptions) => Promise<SafeFetchResponse>
  runAuPocAuditFn?: (input: AuPocRunInput) => AuPocRunResult
  runJurisdictionAuditFn?: (input: JurisdictionAuditInput) => JurisdictionAuditResult
  analyzeRepositoryFn?: (input: RepoAnalysisInput) => RepoAnalysisResult
  dnsLookupFn?: DnsLookupFn
}

function resolveRedactionServerKey(explicitKey?: string): string {
  const key = explicitKey ?? process.env.REDACTION_HMAC_KEY ?? process.env.APP_KEY
  if (!key) {
    throw new Error('Missing redaction HMAC key: provide REDACTION_HMAC_KEY or APP_KEY.')
  }
  return key
}

function resolveJurisdictionProfile(payload: ClaimedAuditJob['payload']): JurisdictionProfile {
  const candidate = payload.jurisdiction
  if (candidate === 'AU' || candidate === 'US-Federal' || candidate === 'US-CA') {
    return candidate
  }
  return 'AU'
}

function summarizeFindings(findings: readonly PersistableAuditFinding[]) {
  const countsByClassification: Record<string, number> = {}
  const countsBySeverity: Record<string, number> = {}
  for (const finding of findings) {
    countsByClassification[finding.classification] =
      (countsByClassification[finding.classification] ?? 0) + 1
    countsBySeverity[finding.severity] = (countsBySeverity[finding.severity] ?? 0) + 1
  }
  return { countsByClassification, countsBySeverity }
}

function mapAuditStatusToTerminal(status: JurisdictionAuditResult['status']): TerminalScanStatus {
  switch (status) {
    case 'completed':
      return 'completed'
    case 'incomplete_blocked_by_control':
      return 'incomplete_blocked_by_control'
    case 'failed_recoverable':
      return 'failed_recoverable'
    case 'failed_terminal':
      return 'failed_terminal'
    default:
      return 'failed'
  }
}

async function executeRuntimeAudit(
  options: DefaultAuditProcessorOptions,
  input: JurisdictionAuditInput
): Promise<JurisdictionAuditResult> {
  if (options.runJurisdictionAuditFn) {
    return options.runJurisdictionAuditFn(input)
  }
  if (options.runAuPocAuditFn) {
    const legacy = options.runAuPocAuditFn({
      evidence: input.evidence,
      targetId: input.targetId,
      serverKey: input.serverKey,
      privacyPageStatus: input.privacyPageStatus,
      repoConnected: input.repoConnected,
    })
    return { ...legacy, jurisdiction: input.jurisdiction, composedProfiles: [input.jurisdiction] }
  }
  const mod = await import('@gotchaslop/audit-engine')
  return mod.runJurisdictionAudit(input)
}

async function executeRepoAnalysisIfEnabled(
  options: DefaultAuditProcessorOptions,
  payload: ClaimedAuditJob['payload'],
  jurisdiction: JurisdictionProfile,
  serverKey: string
): Promise<RepoAnalysisResult | null> {
  const nodeEnv = options.nodeEnv ?? process.env.NODE_ENV
  const localRepoPath = nodeEnv === 'production' ? undefined : options.repoPath
  if (!payload.repositoryRef && !localRepoPath) return null
  if (options.analyzeRepositoryFn) {
    return options.analyzeRepositoryFn({
      targetId: payload.targetId,
      serverKey,
      jurisdiction,
      ...(localRepoPath ? { localRepoPath } : {}),
    })
  }
  if (!localRepoPath) return null
  const mod = await import('@gotchaslop/audit-engine')
  return mod.analyzeRepository({
    targetId: payload.targetId,
    serverKey,
    jurisdiction,
    localRepoPath,
  })
}

function mergeFindings(
  runtimeFindings: readonly PersistableAuditFinding[],
  repoFindings: readonly PersistableAuditFinding[]
): PersistableAuditFinding[] {
  const byId = new Map<string, PersistableAuditFinding>()
  for (const finding of runtimeFindings) byId.set(finding.id, finding)
  for (const finding of repoFindings) {
    if (!byId.has(finding.id)) byId.set(finding.id, finding)
  }
  return [...byId.values()]
}

async function collectAndStoreEvidence(
  job: ClaimedAuditJob,
  artifactStore: ArtifactStore,
  findingPersistence: FindingPersistenceService,
  options: DefaultAuditProcessorOptions
) {
  const payload = job.payload
  const serverKey = resolveRedactionServerKey(options.redactionServerKey)
  const dnsLookupFn: DnsLookupFn =
    options.dnsLookupFn ?? (async (hostname: string) => dnsLookupPromises(hostname, { all: true }))
  const harness = await mintDevShowcaseHarness(
    payload.targetUrl,
    options.nodeEnv ?? process.env.NODE_ENV,
    dnsLookupFn
  )
  let collectUrlFn = options.collectUrlFn
  if (!collectUrlFn) {
    const collectorMod = await import('@gotchaslop/audit-engine/collector')
    collectUrlFn = collectorMod.collectUrl
  }
  const collectorOptions: CollectorOptions | undefined = harness
    ? { proxyOptions: { harnessToken: harness.harnessToken, harnessSecret: harness.harnessSecret } }
    : undefined
  const evidence = await collectUrlFn(payload.targetUrl, collectorOptions)
  const storageKey = `workspaces/${job.workspaceId}/scans/${job.scanExecutionId}/evidence.json`
  const stored = await artifactStore.putRedactedArtifact({
    workspaceId: job.workspaceId,
    scanExecutionId: job.scanExecutionId,
    targetId: payload.targetId,
    kind: 'collected_evidence',
    storageKey,
    contentType: 'application/json',
    payload: evidence as unknown as Record<string, unknown>,
    redactionServerKey: serverKey,
  })
  await findingPersistence.recordArtifactRef({
    workspaceId: job.workspaceId,
    scanExecutionId: job.scanExecutionId,
    kind: 'collected_evidence',
    storageKey: stored.storageKey,
    contentType: stored.contentType,
    byteSize: stored.byteSize,
    sha256: stored.sha256,
  })
  return { payload, harness, evidence, serverKey }
}

/**
 * Default AuditJobProcessor collecting target evidence, storing redacted artifacts,
 * probing /privacy, running jurisdiction + optional static repository checks,
 * persisting merged findings, and returning real counts.
 */
export function buildDefaultAuditProcessor(
  artifactStore: ArtifactStore,
  findingPersistence: FindingPersistenceService,
  options: DefaultAuditProcessorOptions = {}
): AuditJobProcessor {
  return async (job) => {
    const { payload, harness, evidence, serverKey } = await collectAndStoreEvidence(
      job,
      artifactStore,
      findingPersistence,
      options
    )
    const jurisdiction = resolveJurisdictionProfile(payload)
    let safeFetchFn = options.safeFetchFn
    if (!safeFetchFn) {
      const networkMod = await import('@gotchaslop/audit-engine/network-guard')
      safeFetchFn = networkMod.safeFetch
    }
    const privacyPageStatus =
      evidence.status === 'ok'
        ? await probePrivacyPageStatus(payload.targetUrl, harness, safeFetchFn)
        : null
    const canRunRepoAnalysis =
      evidence.status === 'ok' || evidence.status === 'incomplete_blocked_by_control'
    const repoResult = canRunRepoAnalysis
      ? await executeRepoAnalysisIfEnabled(options, payload, jurisdiction, serverKey)
      : null
    const auditResult = await executeRuntimeAudit(options, {
      evidence,
      jurisdiction,
      targetId: payload.targetId,
      serverKey,
      privacyPageStatus,
      repoConnected: Boolean(repoResult),
    })
    const mergedFindings = mergeFindings(auditResult.findings, repoResult?.findings ?? [])
    if (mergedFindings.length > 0) {
      await findingPersistence.persistFindings({
        workspaceId: job.workspaceId,
        scanExecutionId: job.scanExecutionId,
        targetId: payload.targetId,
        findings: mergedFindings,
        redactionServerKey: serverKey,
      })
    }
    const { countsByClassification, countsBySeverity } = summarizeFindings(mergedFindings)
    return {
      targetStatus: mapAuditStatusToTerminal(auditResult.status),
      countsByClassification,
      countsBySeverity,
      summaryExtra: {
        jurisdiction,
        composedProfiles: auditResult.composedProfiles,
        collectorStatus: evidence.status,
        controlReason: evidence.controlReason ?? null,
        privacyPageStatus,
        runtimeFindingsCount: auditResult.findings.length,
        repoFindingsCount: repoResult?.findings.length ?? 0,
        findingsPersisted: mergedFindings.length,
      },
    }
  }
}
