import { randomBytes } from 'node:crypto'
import { lookup as dnsLookupPromises } from 'node:dns/promises'
import type { CollectedEvidence, CollectorOptions } from '@gotchaslop/audit-engine/collector'
import type {
  HarnessAllowlistEntry,
  SafeFetchOptions,
  SafeFetchResponse,
} from '@gotchaslop/audit-engine/network-guard'
import type { AuPocRunInput, AuPocRunResult } from '@gotchaslop/audit-engine/runner'
import type { ClaimedAuditJob } from '../drivers/queue_types.js'
import type { ArtifactStore } from '../storage/artifact_store.js'
import type { FindingPersistenceService } from './finding_persistence_service.js'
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
  collectUrlFn?: (targetUrl: string, options?: CollectorOptions) => Promise<CollectedEvidence>
  safeFetchFn?: (url: string, options?: SafeFetchOptions) => Promise<SafeFetchResponse>
  runAuPocAuditFn?: (input: AuPocRunInput) => AuPocRunResult
  dnsLookupFn?: (hostname: string) => Promise<Array<{ address: string; family: number }>>
}

const DEV_SHOWCASE_HARNESS_ORIGINS = new Set([
  'http://demo-vibe-saas:4173',
  'http://localhost:4173',
  'http://127.0.0.1:4173',
])

const HARNESS_TOKEN_TTL_MS = 5 * 60 * 1000
const PRIVACY_PROBE_TIMEOUT_MS = 5000

function resolveRedactionServerKey(explicitKey?: string): string {
  const key = explicitKey ?? process.env.REDACTION_HMAC_KEY ?? process.env.APP_KEY
  if (!key) {
    throw new Error('Missing redaction HMAC key: provide REDACTION_HMAC_KEY or APP_KEY.')
  }
  return key
}

async function mintDevShowcaseHarness(
  targetUrl: string,
  nodeEnv: string | undefined,
  dnsLookupFn: (hostname: string) => Promise<Array<{ address: string; family: number }>>
): Promise<{ harnessToken: string; harnessSecret: string } | null> {
  if (nodeEnv === 'production') {
    return null
  }

  let parsed: URL
  try {
    parsed = new URL(targetUrl)
  } catch {
    return null
  }

  if (!DEV_SHOWCASE_HARNESS_ORIGINS.has(parsed.origin)) {
    return null
  }

  const port = parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80
  const resolved = await dnsLookupFn(parsed.hostname).catch(() => [])
  if (resolved.length === 0) {
    return null
  }

  const expiresAt = Date.now() + HARNESS_TOKEN_TTL_MS
  const entries: HarnessAllowlistEntry[] = resolved.map((record) => ({
    host: parsed.hostname.toLowerCase(),
    ip: record.address,
    port,
    expiresAt,
  }))

  const { signHarnessAllowlistToken } = await import('@gotchaslop/audit-engine/network-guard')
  const harnessSecret = randomBytes(32).toString('hex')
  const harnessToken = signHarnessAllowlistToken(entries, harnessSecret)
  return { harnessToken, harnessSecret }
}

async function probePrivacyPageStatus(
  targetUrl: string,
  harness: { harnessToken: string; harnessSecret: string } | null,
  safeFetchFn: (url: string, options?: SafeFetchOptions) => Promise<SafeFetchResponse>
): Promise<number | null> {
  let privacyUrl: string
  try {
    privacyUrl = new URL('/privacy', targetUrl).toString()
  } catch {
    return null
  }

  try {
    const res = await safeFetchFn(privacyUrl, {
      method: 'GET',
      timeoutMs: PRIVACY_PROBE_TIMEOUT_MS,
      ...(harness ?? {}),
    })
    return res.status
  } catch {
    return null
  }
}

function summarizeFindings(findings: AuPocRunResult['findings']): {
  countsByClassification: Record<string, number>
  countsBySeverity: Record<string, number>
} {
  const countsByClassification: Record<string, number> = {}
  const countsBySeverity: Record<string, number> = {}

  for (const finding of findings) {
    countsByClassification[finding.classification] =
      (countsByClassification[finding.classification] ?? 0) + 1
    countsBySeverity[finding.severity] = (countsBySeverity[finding.severity] ?? 0) + 1
  }

  return { countsByClassification, countsBySeverity }
}

function mapAuditStatusToTerminal(status: AuPocRunResult['status']): TerminalScanStatus {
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

async function resolveCollectUrl(
  custom?: DefaultAuditProcessorOptions['collectUrlFn']
): Promise<NonNullable<DefaultAuditProcessorOptions['collectUrlFn']>> {
  if (custom) return custom
  const mod = await import('@gotchaslop/audit-engine/collector')
  return mod.collectUrl
}

async function resolveSafeFetch(
  custom?: DefaultAuditProcessorOptions['safeFetchFn']
): Promise<NonNullable<DefaultAuditProcessorOptions['safeFetchFn']>> {
  if (custom) return custom
  const mod = await import('@gotchaslop/audit-engine/network-guard')
  return mod.safeFetch
}

async function resolveRunAuPocAudit(
  custom?: DefaultAuditProcessorOptions['runAuPocAuditFn']
): Promise<NonNullable<DefaultAuditProcessorOptions['runAuPocAuditFn']>> {
  if (custom) return custom
  const mod = await import('@gotchaslop/audit-engine/runner')
  return mod.runAuPocAudit
}

/**
 * Default AuditJobProcessor collecting target evidence, storing redacted artifacts,
 * probing /privacy, running AU PoC rules, persisting findings, and returning real counts.
 */
export function buildDefaultAuditProcessor(
  artifactStore: ArtifactStore,
  findingPersistence: FindingPersistenceService,
  options: DefaultAuditProcessorOptions = {}
): AuditJobProcessor {
  const dnsLookupFn =
    options.dnsLookupFn ?? (async (hostname: string) => dnsLookupPromises(hostname, { all: true }))

  return async (job) => {
    const nodeEnv = options.nodeEnv ?? process.env.NODE_ENV
    const harness = await mintDevShowcaseHarness(job.payload.targetUrl, nodeEnv, dnsLookupFn)
    const collectUrlFn = await resolveCollectUrl(options.collectUrlFn)
    const collectorOptions: CollectorOptions | undefined = harness
      ? {
          proxyOptions: {
            harnessToken: harness.harnessToken,
            harnessSecret: harness.harnessSecret,
          },
        }
      : undefined
    const evidence = await collectUrlFn(job.payload.targetUrl, collectorOptions)

    const serverKey = resolveRedactionServerKey(options.redactionServerKey)
    const storageKey = `workspaces/${job.workspaceId}/scans/${job.scanExecutionId}/evidence.json`
    const stored = await artifactStore.putRedactedArtifact({
      workspaceId: job.workspaceId,
      scanExecutionId: job.scanExecutionId,
      targetId: job.payload.targetId,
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

    const safeFetchFn = await resolveSafeFetch(options.safeFetchFn)
    const privacyPageStatus =
      evidence.status === 'ok'
        ? await probePrivacyPageStatus(job.payload.targetUrl, harness, safeFetchFn)
        : null

    const runAuPocAuditFn = await resolveRunAuPocAudit(options.runAuPocAuditFn)
    const auditResult = runAuPocAuditFn({
      evidence,
      targetId: job.payload.targetId,
      serverKey,
      privacyPageStatus,
      repoConnected: Boolean(job.payload.repositoryRef),
    })

    if (auditResult.findings.length > 0) {
      await findingPersistence.persistFindings({
        workspaceId: job.workspaceId,
        scanExecutionId: job.scanExecutionId,
        targetId: job.payload.targetId,
        findings: auditResult.findings,
        redactionServerKey: serverKey,
      })
    }

    const { countsByClassification, countsBySeverity } = summarizeFindings(auditResult.findings)
    const targetStatus = mapAuditStatusToTerminal(auditResult.status)

    return {
      targetStatus,
      countsByClassification,
      countsBySeverity,
      summaryExtra: {
        collectorStatus: evidence.status,
        controlReason: evidence.controlReason ?? null,
        privacyPageStatus,
        findingsPersisted: auditResult.findings.length,
      },
    }
  }
}
