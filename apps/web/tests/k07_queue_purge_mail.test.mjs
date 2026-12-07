import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { runAuPocAudit } from '@gotchaslop/audit-engine/runner'
import {
  buildSecretFreeScanEmail,
  InMemoryScanCompletedMailer,
  ScanCompletedNotification,
} from '../build/app/mailers/scan_completed_mailer.js'
import { DatabaseQueueDriver } from '../build/app/scans/drivers/database_queue_driver.js'
import {
  CLAIM_NEXT_JOB_SKIP_LOCKED_SQL,
  LucidAuditJobQueueStore,
} from '../build/app/scans/drivers/lucid_audit_job_store.js'
import { InMemoryAuditJobQueueStore } from '../build/app/scans/drivers/memory_audit_job_store.js'
import { AuditWorkerLoop } from '../build/app/scans/services/audit_worker_loop.js'
import { buildDefaultAuditProcessor } from '../build/app/scans/services/default_audit_processor.js'
import {
  FindingPersistenceService,
  InMemoryFindingPersistenceRepository,
} from '../build/app/scans/services/finding_persistence_service.js'
import { InMemoryPurgeRepository } from '../build/app/scans/services/purge_repositories.js'
import { PurgeService } from '../build/app/scans/services/purge_service.js'
import {
  InMemoryScanCompletionRepository,
  LucidScanCompletionRepository,
  ScanCompletionService,
} from '../build/app/scans/services/scan_completion_service.js'
import {
  InMemoryScanDispatchRepository,
  ScanDispatchService,
} from '../build/app/scans/services/scan_dispatch_service.js'
import {
  InMemoryStaleLockReaperRepository,
  LucidStaleLockReaperRepository,
  StaleLockReaper,
} from '../build/app/scans/services/stale_lock_reaper.js'
import {
  createArtifactStoreFromEnv,
  InMemoryArtifactStore,
  S3CompatibleArtifactStore,
} from '../build/app/scans/storage/artifact_store.js'
import { TargetAuthorityGuard } from '../build/app/targets/services/target_authority_guard.js'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)
const webRoot = path.resolve(__dirname, '..')

const TEST_HMAC_KEY = 'k07-test-redaction-server-key'
const RAW_STRIPE = 'sk_test_gotchaslop_secret_9876543210'
const RAW_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.signaturePayloadValue123'
const RAW_COOKIE = 'Set-Cookie: session_id=super_secret_cookie_value_123456; HttpOnly'

function makeJobPayload(overrides = {}) {
  return {
    scanExecutionId: overrides.scanExecutionId ?? '11111111-1111-4111-8111-111111111111',
    workspaceId: overrides.workspaceId ?? 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    targetId: overrides.targetId ?? '22222222-2222-4222-8222-222222222222',
    targetUrl: overrides.targetUrl ?? 'http://demo-vibe-saas:4173',
    jurisdiction: overrides.jurisdiction ?? 'AU',
    requestedAt: overrides.requestedAt ?? new Date().toISOString(),
  }
}

describe('K07 DatabaseQueueDriver (C03 & SC-04)', () => {
  it('enqueues within <300ms and emits PostgreSQL SKIP LOCKED SQL on claim', async () => {
    const executedQueries = []
    const fakeExecutor = {
      async transaction(callback) {
        return callback({
          async rawQuery(sql, bindings = []) {
            executedQueries.push({ sql, bindings })
            if (sql.includes('COUNT(*)')) {
              return { rows: [{ active_count: 0 }], rowCount: 1 }
            }
            if (sql.includes('FOR UPDATE SKIP LOCKED')) {
              return {
                rows: [
                  {
                    id: 'job-sql-1',
                    workspace_id: 'ws-1',
                    scan_execution_id: 'scan-1',
                    payload: makeJobPayload({ workspaceId: 'ws-1', scanExecutionId: 'scan-1' }),
                    attempts: 0,
                    max_attempts: 3,
                  },
                ],
                rowCount: 1,
              }
            }
            if (sql.includes('RETURNING')) {
              return {
                rows: [
                  {
                    id: 'job-sql-1',
                    workspace_id: 'ws-1',
                    scan_execution_id: 'scan-1',
                    payload: makeJobPayload({ workspaceId: 'ws-1', scanExecutionId: 'scan-1' }),
                    attempts: 1,
                    max_attempts: 3,
                    locked_at: new Date(),
                    locked_by: 'worker-a',
                  },
                ],
                rowCount: 1,
              }
            }
            return { rows: [], rowCount: 1 }
          },
        })
      },
      async rawQuery(sql, bindings = []) {
        executedQueries.push({ sql, bindings })
        return { rows: [], rowCount: 1 }
      },
    }

    const store = new LucidAuditJobQueueStore(fakeExecutor)
    const driver = new DatabaseQueueDriver(store, { redactionServerKey: TEST_HMAC_KEY })

    const startMs = performance.now()
    const enqueued = await driver.enqueue(makeJobPayload())
    const elapsedMs = performance.now() - startMs

    assert.ok(enqueued.jobId)
    assert.ok(elapsedMs < 300, `Expected enqueue < 300ms, got ${elapsedMs}ms`)
    assert.match(
      CLAIM_NEXT_JOB_SKIP_LOCKED_SQL,
      /FROM audit_jobs[\s\S]*status = 'queued'[\s\S]*available_at <= NOW\(\)[\s\S]*ORDER BY available_at ASC, created_at ASC[\s\S]*LIMIT 1[\s\S]*FOR UPDATE SKIP LOCKED/
    )

    const claimed = await driver.claimNextJob('worker-a')
    assert.equal(claimed?.id, 'job-sql-1')
    assert.equal(claimed?.attempts, 1)
    const txQueries = executedQueries.slice(1).map((q) => q.sql)
    const advisoryIdx = txQueries.findIndex((sql) => sql.includes('pg_advisory_xact_lock(74291001)'))
    const countIdx = txQueries.findIndex((sql) => sql.includes('COUNT(*)'))
    const skipLockedIdx = txQueries.findIndex((sql) => sql.includes('LIMIT 1\nFOR UPDATE SKIP LOCKED'))
    assert.ok(advisoryIdx >= 0, 'Expected claimNextJob to acquire pg_advisory_xact_lock(74291001)')
    assert.ok(advisoryIdx < countIdx, 'Expected advisory lock before COUNT_GLOBAL_RUNNING_SQL')
    assert.ok(countIdx < skipLockedIdx, 'Expected global count before LIMIT 1 FOR UPDATE SKIP LOCKED')
  })

  it('claims jobs atomically across concurrent workers with zero duplicate claims and enforces caps', async () => {
    const memStore = new InMemoryAuditJobQueueStore()
    const driver = new DatabaseQueueDriver(memStore, {
      maxGlobalConcurrency: 4,
      maxWorkspaceConcurrency: 2,
      redactionServerKey: TEST_HMAC_KEY,
    })

    // Enqueue 3 jobs in workspace A and 2 jobs in workspace B
    for (let i = 0; i < 3; i += 1) {
      await driver.enqueue(
        makeJobPayload({
          workspaceId: 'ws-a',
          scanExecutionId: `scan-a-${i}`,
          requestedAt: new Date(Date.now() - 1000 + i).toISOString(),
        })
      )
    }
    for (let i = 0; i < 2; i += 1) {
      await driver.enqueue(
        makeJobPayload({
          workspaceId: 'ws-b',
          scanExecutionId: `scan-b-${i}`,
          requestedAt: new Date(Date.now() - 500 + i).toISOString(),
        })
      )
    }

    // 6 concurrent workers poll simultaneously with global cap = 4 and per-workspace cap = 2
    const claims = await Promise.all([
      driver.claimNextJob('w1'),
      driver.claimNextJob('w2'),
      driver.claimNextJob('w3'),
      driver.claimNextJob('w4'),
      driver.claimNextJob('w5'),
      driver.claimNextJob('w6'),
    ])

    const nonNullClaims = claims.filter((item) => item !== null)
    assert.equal(nonNullClaims.length, 4, 'Expected global concurrency cap of 4 to limit claims')

    const claimedIds = nonNullClaims.map((item) => item.id)
    assert.equal(new Set(claimedIds).size, claimedIds.length, 'Expected zero duplicate claims')

    const wsACount = nonNullClaims.filter((item) => item.workspaceId === 'ws-a').length
    const wsBCount = nonNullClaims.filter((item) => item.workspaceId === 'ws-b').length
    assert.equal(wsACount, 2, 'Expected per-workspace cap of 2 for ws-a')
    assert.equal(wsBCount, 2, 'Expected ws-b to claim 2 jobs without starvation')

    // Cancelling the remaining queued ws-a job prevents claiming after ws-a jobs finish
    const remainingWsA = [...memStore.jobs.values()].find((job) => job.status === 'queued')
    assert.ok(remainingWsA)
    await driver.cancel(remainingWsA.scanExecutionId)

    for (const claim of nonNullClaims) {
      await driver.completeJob(claim.id, claim.lockedBy)
    }
    const afterCancel = await driver.claimNextJob('w1')
    assert.equal(afterCancel, null)
  })

  it('redacts secrets in last_error on failJob and transitions queued -> failed_recoverable', async () => {
    const memStore = new InMemoryAuditJobQueueStore()
    const driver = new DatabaseQueueDriver(memStore, {
      defaultMaxAttempts: 2,
      retryDelayMs: 0,
      redactionServerKey: TEST_HMAC_KEY,
    })

    const { jobId } = await driver.enqueue(makeJobPayload())
    const first = await driver.claimNextJob('worker-1')
    assert.equal(first?.id, jobId)

    const outcome1 = await driver.failJob(jobId, 'worker-1', `Upstream leaked ${RAW_STRIPE}`)
    assert.equal(outcome1, 'requeued')
    const saved1 = memStore.jobs.get(jobId)
    assert.ok(saved1?.lastError && !saved1.lastError.includes(RAW_STRIPE))

    const second = await driver.claimNextJob('worker-2')
    assert.equal(second?.attempts, 2)
    const outcome2 = await driver.failJob(jobId, 'worker-2', 'Still failing')
    assert.equal(outcome2, 'failed_recoverable')
    assert.equal(memStore.jobs.get(jobId)?.status, 'failed_recoverable')
  })
})

describe('K07 Pre-S3 & Pre-DB Redaction (C05 & SC-10)', () => {
  it('scrubs secrets before S3 PUT with SigV4 headers and computes SHA-256 + byteSize', async () => {
    const requests = []
    const fakeFetch = async (url, init) => {
      requests.push({ url: String(url), method: init.method, headers: init.headers, body: init.body })
      return new Response('', { status: 200 })
    }

    const s3 = new S3CompatibleArtifactStore({
      endpoint: 'http://127.0.0.1:9000',
      bucket: 'gotchaslop-artifacts',
      region: 'us-east-1',
      accessKeyId: 'minioadmin',
      secretAccessKey: 'miniosecret',
      fetchFn: fakeFetch,
    })

    const stored = await s3.putRedactedArtifact({
      workspaceId: 'ws-1',
      scanExecutionId: 'scan-1',
      targetId: 'target-1',
      kind: 'collected_evidence',
      storageKey: 'workspaces/ws-1/scans/scan-1/evidence.json',
      contentType: 'application/json',
      redactionServerKey: TEST_HMAC_KEY,
      payload: {
        stripeKey: RAW_STRIPE,
        jwt: RAW_JWT,
        headers: { 'set-cookie': RAW_COOKIE },
      },
    })

    assert.equal(requests.length, 1)
    const req = requests[0]
    assert.match(req.headers.authorization, /^AWS4-HMAC-SHA256 Credential=minioadmin\//)
    assert.ok(req.headers['x-amz-date'])
    assert.ok(req.headers['x-amz-content-sha256'])
    assert.ok(!req.body.includes(RAW_STRIPE), 'Raw Stripe key must never reach S3')
    assert.ok(!req.body.includes(RAW_JWT), 'Raw JWT must never reach S3')
    assert.ok(!req.body.includes('super_secret_cookie_value_123456'), 'Raw cookie must never reach S3')
    assert.equal(stored.byteSize, Buffer.byteLength(req.body, 'utf8'))
    assert.equal(stored.sha256, createHash('sha256').update(req.body, 'utf8').digest('hex'))
    assert.ok(stored.redactedCount >= 3)
  })

  it('scrubs secrets before PostgreSQL findings persistence and retains HMAC-SHA256 fingerprint', async () => {
    const repo = new InMemoryFindingPersistenceRepository()
    const service = new FindingPersistenceService(repo)

    const persisted = await service.persistFindings({
      workspaceId: 'ws-1',
      scanExecutionId: 'scan-1',
      targetId: 'target-1',
      redactionServerKey: TEST_HMAC_KEY,
      findings: [
        {
          id: 'finding-1',
          rule: {
            id: 'SEC-001',
            version: '1.0.0',
            sourceCitation: 'C05',
            sourceEffectiveDate: '2026-01-01',
            jurisdiction: 'AU',
            exclusions: [],
            evidenceBoundary: 'Public bundle',
          },
          classification: 'observed_fact',
          severity: 'critical',
          title: `Exposed secret ${RAW_STRIPE}`,
          summary: `Found JWT ${RAW_JWT} and ${RAW_COOKIE}`,
          evidenceSnippet: `const key = "${RAW_STRIPE}"`,
          location: 'app.js:12',
          confidenceLevel: 'high_deterministic_ast',
          regressionRiskTier: 'low_deterministic',
        },
      ],
    })

    assert.equal(persisted.length, 1)
    assert.equal(repo.findings.length, 1)
    const serializedDbRow = JSON.stringify(repo.findings[0])
    assert.ok(!serializedDbRow.includes(RAW_STRIPE), 'Raw Stripe key must never reach DB')
    assert.ok(!serializedDbRow.includes(RAW_JWT), 'Raw JWT must never reach DB')
    assert.ok(!serializedDbRow.includes('super_secret_cookie_value_123456'), 'Raw cookie must never reach DB')
    assert.match(repo.findings[0].secretFingerprintHmac, /^[0-9a-f]{64}$/)
  })
})

describe('K07 StaleLockReaper (C10)', () => {
  it('requeues crashed jobs below maxAttempts and marks exhausted jobs failed_recoverable', async () => {
    const memStore = new InMemoryAuditJobQueueStore()
    const now = new Date('2026-12-02T05:00:00.000Z')
    const staleLockedAt = new Date(now.getTime() - 10 * 60 * 1000)
    const freshLockedAt = new Date(now.getTime() - 15 * 1000)

    memStore.jobs.set('job-retryable', {
      id: 'job-retryable',
      workspaceId: 'ws-1',
      scanExecutionId: 'scan-retry',
      status: 'running',
      payload: makeJobPayload({ scanExecutionId: 'scan-retry' }),
      attempts: 1,
      maxAttempts: 3,
      lockedAt: staleLockedAt,
      lockedBy: 'dead-worker-1',
      availableAt: staleLockedAt,
      lastError: null,
      createdAt: staleLockedAt,
      updatedAt: staleLockedAt,
    })

    memStore.jobs.set('job-exhausted', {
      id: 'job-exhausted',
      workspaceId: 'ws-1',
      scanExecutionId: 'scan-exhausted',
      status: 'running',
      payload: makeJobPayload({ scanExecutionId: 'scan-exhausted' }),
      attempts: 3,
      maxAttempts: 3,
      lockedAt: staleLockedAt,
      lockedBy: 'dead-worker-2',
      availableAt: staleLockedAt,
      lastError: null,
      createdAt: staleLockedAt,
      updatedAt: staleLockedAt,
    })

    memStore.jobs.set('job-active', {
      id: 'job-active',
      workspaceId: 'ws-1',
      scanExecutionId: 'scan-active',
      status: 'running',
      payload: makeJobPayload({ scanExecutionId: 'scan-active' }),
      attempts: 1,
      maxAttempts: 3,
      lockedAt: freshLockedAt,
      lockedBy: 'live-worker',
      availableAt: freshLockedAt,
      lastError: null,
      createdAt: freshLockedAt,
      updatedAt: freshLockedAt,
    })

    const reaper = new StaleLockReaper(new InMemoryStaleLockReaperRepository(memStore.jobs), {
      staleLockTimeoutMs: 60_000,
    })
    const result = await reaper.reapStaleLocks(now)

    assert.deepEqual(result.requeuedJobIds, ['job-retryable'])
    assert.deepEqual(result.failedJobIds, ['job-exhausted'])
    assert.deepEqual(result.exhaustedScanExecutionIds, ['scan-exhausted'])
    assert.equal(memStore.jobs.get('job-retryable')?.status, 'queued')
    assert.equal(memStore.jobs.get('job-retryable')?.lastError, 'reclaimed_stale_lock')
    assert.equal(memStore.jobs.get('job-exhausted')?.status, 'failed_recoverable')
    assert.equal(memStore.jobs.get('job-exhausted')?.lastError, 'reclaimed_stale_lock')
    assert.equal(memStore.jobs.get('job-active')?.status, 'running')
  })

  it('uses FOR UPDATE SKIP LOCKED in LucidStaleLockReaperRepository SQL', async () => {
    const queries = []
    const lucidReaper = new LucidStaleLockReaperRepository({
      async transaction(cb) {
        return cb({
          async rawQuery(sql) {
            queries.push(sql)
            if (sql.includes('FOR UPDATE SKIP LOCKED')) {
              return {
                rows: [
                  {
                    id: 'j-1',
                    workspace_id: 'ws-1',
                    scan_execution_id: 's-1',
                    attempts: 3,
                    max_attempts: 3,
                  },
                ],
                rowCount: 1,
              }
            }
            return { rows: [], rowCount: 1 }
          },
        })
      },
      async rawQuery() {
        return { rows: [], rowCount: 0 }
      },
    })

    const res = await lucidReaper.reapExpiredLocks(new Date(), new Date())
    assert.deepEqual(res.failedJobIds, ['j-1'])
    assert.deepEqual(res.exhaustedScanExecutionIds, ['s-1'])
    assert.ok(queries.some((q) => q.includes('FOR UPDATE SKIP LOCKED')))
    assert.ok(queries.some((q) => q.includes("SET status = 'failed_recoverable'")))
  })
})

describe('K07 Retryable Purge Service & Routes (C05 & SC-11)', () => {
  it('deletes S3 first, records retry_pending on S3 failure, then succeeds on retry with non-PII deletion_events', async () => {
    const artifactStore = new InMemoryArtifactStore()
    await artifactStore.putRedactedArtifact({
      workspaceId: 'ws-1',
      scanExecutionId: 'scan-1',
      targetId: 'target-1',
      kind: 'collected_evidence',
      storageKey: 'ws-1/scan-1/evidence.json',
      contentType: 'application/json',
      redactionServerKey: TEST_HMAC_KEY,
      payload: { ok: true, secret: RAW_STRIPE },
    })
    await artifactStore.putRedactedArtifact({
      workspaceId: 'ws-2',
      scanExecutionId: 'scan-other-ws',
      targetId: 'target-2',
      kind: 'collected_evidence',
      storageKey: 'ws-2/scan-other-ws/evidence.json',
      contentType: 'application/json',
      redactionServerKey: TEST_HMAC_KEY,
      payload: { ok: true },
    })

    const state = {
      targets: new Map([
        ['target-1', { id: 'target-1', workspaceId: 'ws-1' }],
        ['target-2', { id: 'target-2', workspaceId: 'ws-2' }],
      ]),
      scanExecutions: new Map([
        ['scan-1', { id: 'scan-1', workspaceId: 'ws-1', targetId: 'target-1' }],
        ['scan-other-ws', { id: 'scan-other-ws', workspaceId: 'ws-2', targetId: 'target-2' }],
      ]),
      artifactRefs: [
        {
          id: 'ref-1',
          workspaceId: 'ws-1',
          scanExecutionId: 'scan-1',
          storageKey: 'ws-1/scan-1/evidence.json',
        },
        {
          id: 'ref-2',
          workspaceId: 'ws-2',
          scanExecutionId: 'scan-other-ws',
          storageKey: 'ws-2/scan-other-ws/evidence.json',
        },
      ],
      findings: [{ id: 'f-1', workspaceId: 'ws-1', scanExecutionId: 'scan-1' }],
      auditJobs: [{ id: 'j-1', workspaceId: 'ws-1', scanExecutionId: 'scan-1' }],
      deletionEvents: [],
    }

    const purgeService = new PurgeService(new InMemoryPurgeRepository(state), artifactStore)

    // Cross-workspace delete must fail closed
    const crossWs = await purgeService.purgeScan({
      workspaceId: 'ws-2',
      scanExecutionId: 'scan-1',
    })
    assert.equal(crossWs.ok, false)
    assert.equal(crossWs.status, 'forbidden_workspace')
    assert.equal(state.scanExecutions.has('scan-1'), true)

    // Transient S3 failure preserves DB records and sets deletion_event to retry_pending
    artifactStore.failDeleteForKeys(['ws-1/scan-1/evidence.json'])
    const firstAttempt = await purgeService.purgeScan({
      workspaceId: 'ws-1',
      scanExecutionId: 'scan-1',
    })
    assert.equal(firstAttempt.ok, false)
    assert.equal(firstAttempt.status, 'retry_pending')
    assert.deepEqual(firstAttempt.remainingStorageKeys, ['ws-1/scan-1/evidence.json'])
    assert.equal(state.scanExecutions.has('scan-1'), true, 'DB rows must remain until S3 succeeds')
    assert.equal(state.deletionEvents.length, 1)
    assert.equal(state.deletionEvents[0].status, 'retry_pending')
    assert.ok(state.deletionEvents[0].backupExpiryAt instanceof Date)

    // Retry succeeds after S3 recovers
    artifactStore.failDeleteForKeys([])
    const retryAttempt = await purgeService.purgeScan({
      workspaceId: 'ws-1',
      scanExecutionId: 'scan-1',
    })
    assert.equal(retryAttempt.ok, true)
    assert.equal(retryAttempt.status, 'completed')
    assert.equal(await artifactStore.getObject('ws-1/scan-1/evidence.json'), null)
    assert.equal(state.scanExecutions.has('scan-1'), false)
    assert.equal(state.findings.length, 0)
    assert.equal(state.artifactRefs.length, 1)
    assert.equal(state.deletionEvents.length, 1)
    assert.equal(state.deletionEvents[0].status, 'completed')
    assert.ok(state.deletionEvents[0].completedAt instanceof Date)

    // Verify other workspace's target & artifact were untouched, and DELETE /targets/:id works
    assert.ok(await artifactStore.getObject('ws-2/scan-other-ws/evidence.json'))
    const targetPurge = await purgeService.purgeTarget({
      workspaceId: 'ws-2',
      targetId: 'target-2',
    })
    assert.equal(targetPurge.ok, true)
    assert.equal(targetPurge.deletedArtifactCount, 1)
    assert.equal(state.targets.has('target-2'), false)
    assert.equal(state.scanExecutions.has('scan-other-ws'), false)
    assert.equal(await artifactStore.getObject('ws-2/scan-other-ws/evidence.json'), null)
  })

  it('wires DELETE /scans/:id and DELETE /targets/:id without playwright* imports in controller', () => {
    const controllerSource = readFileSync(
      path.join(webRoot, 'app', 'scans', 'controllers', 'scans_controller.ts'),
      'utf8'
    )
    const routesSource = readFileSync(path.join(webRoot, 'start', 'routes.ts'), 'utf8')
    assert.doesNotMatch(controllerSource, /playwright/)
    assert.match(routesSource, /router\.delete\('\/scans\/:id'/)
    assert.match(routesSource, /router\.delete\('\/targets\/:id'/)
  })
})

describe('K07 Idempotent Scan Completion & Secret-Free Mailer (C10)', () => {
  it('transitions concurrently once and dispatches exactly 1 secret-free completion email', async () => {
    const repo = new InMemoryScanCompletionRepository()
    repo.executions.set('scan-concurrent-1', {
      id: 'scan-concurrent-1',
      workspaceId: 'ws-1',
      targetId: 'target-1',
      targetLabel: `https://example.com/?token=${RAW_STRIPE}`,
      jurisdiction: 'US-CA',
      recipientEmail: 'owner@gotchaslop.test',
      recipientName: 'Jakeb',
      status: 'running',
      completedAt: null,
      summary: null,
    })

    const mailer = new InMemoryScanCompletedMailer()
    const service = new ScanCompletionService(repo, mailer, {
      appBaseUrl: 'https://app.gotchaslop.test',
      redactionServerKey: TEST_HMAC_KEY,
    })

    const [resA, resB] = await Promise.all([
      service.completeScan({
        scanExecutionId: 'scan-concurrent-1',
        targetStatus: 'completed',
        countsByClassification: { observed_fact: 2, conditional_signal: 1 },
        countsBySeverity: { critical: 1, high: 2 },
      }),
      service.completeScan({
        scanExecutionId: 'scan-concurrent-1',
        targetStatus: 'completed',
        countsByClassification: { observed_fact: 2, conditional_signal: 1 },
        countsBySeverity: { critical: 1, high: 2 },
      }),
    ])

    const transitionedCount = [resA, resB].filter((r) => r.transitioned).length
    const emailedCount = [resA, resB].filter((r) => r.emailDispatched).length
    assert.equal(transitionedCount, 1)
    assert.equal(emailedCount, 1)
    assert.equal(mailer.sentEmails.length, 1)

    const sent = mailer.sentEmails[0]
    assert.ok(!sent.subject.includes(RAW_STRIPE), 'Email subject must redact secrets')
    assert.ok(!sent.text.includes(RAW_STRIPE), 'Email text must redact secrets')
    assert.ok(!sent.html.includes(RAW_STRIPE), 'Email HTML must redact secrets')
    assert.match(sent.text, /observed_fact: 2/)
    assert.match(sent.text, /https:\/\/app\.gotchaslop\.test\/audits\/scans\/scan-concurrent-1/)

    const built = buildSecretFreeScanEmail({
      recipientEmail: 'owner@gotchaslop.test',
      scanExecutionId: 'scan-2',
      targetId: 'target-2',
      targetLabel: `app ${RAW_JWT} ${RAW_COOKIE}`,
      status: 'incomplete_blocked_by_control',
      jurisdiction: 'AU',
      dossierUrl: 'https://app.gotchaslop.test/scans/scan-2',
      countsByClassification: { cannot_determine: 1 },
      countsBySeverity: { info: 1 },
      redactionServerKey: TEST_HMAC_KEY,
    })
    assert.ok(!built.text.includes(RAW_JWT))
    assert.ok(!built.text.includes('super_secret_cookie_value_123456'))
    assert.ok(new ScanCompletedNotification({
      recipientEmail: 'owner@gotchaslop.test',
      scanExecutionId: 'scan-2',
      targetId: 'target-2',
      targetLabel: 'demo-target',
      status: 'completed',
      jurisdiction: 'AU',
      dossierUrl: 'https://app.gotchaslop.test/scans/scan-2',
      countsByClassification: {},
      countsBySeverity: {},
    }).subject.includes('demo-target'))
  })

  it('uses FOR UPDATE row lock in LucidScanCompletionRepository and integrates with AuditWorkerLoop', async () => {
    const queries = []
    const lucidRepo = new LucidScanCompletionRepository({
      async transaction(cb) {
        return cb({
          async rawQuery(sql) {
            queries.push(sql)
            if (sql.includes('FOR UPDATE')) {
              return {
                rows: [
                  {
                    id: 'scan-db-1',
                    workspace_id: 'ws-1',
                    target_id: 't-1',
                    target_url: 'http://demo-vibe-saas:4173',
                    demo_slug: 'demos/vibe-saas-broken',
                    jurisdiction: 'AU',
                    status: 'running',
                    owner_email: 'owner@example.com',
                    owner_full_name: 'Owner',
                  },
                ],
                rowCount: 1,
              }
            }
            return { rows: [], rowCount: 1 }
          },
        })
      },
      async rawQuery() {
        return { rows: [], rowCount: 0 }
      },
    })

    const transition = await lucidRepo.transitionToTerminal({
      scanExecutionId: 'scan-db-1',
      targetStatus: 'completed',
      countsByClassification: { observed_fact: 1 },
      countsBySeverity: { high: 1 },
    })
    assert.equal(transition.transitioned, true)
    assert.ok(queries.some((q) => q.includes('FOR UPDATE')))

    // Worker loop end-to-end single-cycle smoke check
    const memQueue = new InMemoryAuditJobQueueStore()
    const driver = new DatabaseQueueDriver(memQueue, { redactionServerKey: TEST_HMAC_KEY })
    const reaper = new StaleLockReaper(new InMemoryStaleLockReaperRepository(memQueue.jobs))
    const completionRepo = new InMemoryScanCompletionRepository()
    completionRepo.executions.set('scan-loop-1', {
      id: 'scan-loop-1',
      workspaceId: 'ws-1',
      targetId: 'target-1',
      targetLabel: 'demos/vibe-saas-broken',
      jurisdiction: 'AU',
      recipientEmail: 'owner@gotchaslop.test',
      recipientName: null,
      status: 'queued',
      completedAt: null,
      summary: null,
    })
    const mailer = new InMemoryScanCompletedMailer()
    const completionService = new ScanCompletionService(completionRepo, mailer, {
      redactionServerKey: TEST_HMAC_KEY,
    })

    await driver.enqueue(makeJobPayload({ scanExecutionId: 'scan-loop-1', workspaceId: 'ws-1' }))

    const loop = new AuditWorkerLoop(driver, reaper, {
      workerId: 'test-worker-1',
      concurrency: 2,
      completionService,
      processor: async () => ({
        targetStatus: 'completed',
        countsByClassification: { observed_fact: 3 },
        countsBySeverity: { high: 1, medium: 2 },
      }),
    })

    const cycle = await loop.runOnce()
    assert.equal(cycle.claimedCount, 1)
    assert.equal(cycle.completedCount, 1)
    assert.equal(cycle.failedCount, 0)
    assert.equal(mailer.sentEmails.length, 1)

    const commandSource = readFileSync(path.join(webRoot, 'commands', 'audit_work.ts'), 'utf8')
    assert.match(commandSource, /--once|declare once: boolean/)
    assert.match(commandSource, /declare concurrency: number/)
    assert.match(commandSource, /get staysAlive\(\): boolean/)
    assert.match(commandSource, /SIGTERM/)
    assert.match(commandSource, /SIGINT/)
  })
})

describe('K07 Specialist Review Regression Fixes', () => {
  it('redacts secrets in sanitizeErrorMessage even when REDACTION_HMAC_KEY and APP_KEY are unset', async () => {
    const prevRedactionKey = process.env.REDACTION_HMAC_KEY
    const prevAppKey = process.env.APP_KEY
    delete process.env.REDACTION_HMAC_KEY
    delete process.env.APP_KEY

    try {
      const memStore = new InMemoryAuditJobQueueStore()
      const driver = new DatabaseQueueDriver(memStore, { retryDelayMs: 0 })
      const { jobId } = await driver.enqueue(makeJobPayload())
      await driver.claimNextJob('worker-no-key')

      await driver.failJob(jobId, 'worker-no-key', `Leaked ${RAW_STRIPE} and ${RAW_JWT}`)
      const savedError = memStore.jobs.get(jobId)?.lastError ?? ''
      assert.ok(!savedError.includes(RAW_STRIPE), 'Stripe key must be redacted without env key')
      assert.ok(!savedError.includes(RAW_JWT), 'JWT must be redacted without env key')
    } finally {
      if (prevRedactionKey !== undefined) process.env.REDACTION_HMAC_KEY = prevRedactionKey
      if (prevAppKey !== undefined) process.env.APP_KEY = prevAppKey
    }
  })

  it('createArtifactStoreFromEnv fails closed in production or partial S3 config and sets fetch timeouts', async () => {
    const keys = ['NODE_ENV', 'S3_ENDPOINT', 'S3_BUCKET', 'S3_ACCESS_KEY_ID', 'S3_SECRET_ACCESS_KEY']
    const saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]))

    try {
      for (const k of keys) delete process.env[k]
      process.env.NODE_ENV = 'test'
      assert.ok(createArtifactStoreFromEnv() instanceof InMemoryArtifactStore)

      process.env.NODE_ENV = 'production'
      assert.throws(() => createArtifactStoreFromEnv(), /Missing S3 artifact store configuration/)

      process.env.NODE_ENV = 'development'
      process.env.S3_ENDPOINT = 'http://127.0.0.1:9000'
      assert.throws(() => createArtifactStoreFromEnv(), /Incomplete S3 artifact store configuration/)

      process.env.S3_BUCKET = 'gotchaslop-artifacts'
      process.env.S3_ACCESS_KEY_ID = 'minioadmin'
      process.env.S3_SECRET_ACCESS_KEY = 'miniosecret'
      const signals = []
      let cancelledBodies = 0
      const store = createArtifactStoreFromEnv(async (_url, init) => {
        signals.push(init?.signal)
        return {
          ok: true,
          status: 200,
          headers: new Headers(),
          body: {
            async cancel() {
              cancelledBodies += 1
            },
          },
          async text() {
            return '{}'
          },
        }
      })
      assert.ok(store instanceof S3CompatibleArtifactStore)
      await store.putRedactedArtifact({
        workspaceId: 'ws-1',
        scanExecutionId: 'scan-1',
        targetId: 't-1',
        kind: 'collected_evidence',
        storageKey: 'ws-1/scan-1/ev.json',
        contentType: 'application/json',
        redactionServerKey: TEST_HMAC_KEY,
        payload: { ok: true },
      })
      await store.deleteObjects(['ws-1/scan-1/ev.json'])
      assert.equal(signals.length, 2)
      assert.ok(signals.every((s) => s instanceof AbortSignal))
      assert.equal(cancelledBodies, 2)
    } finally {
      for (const k of keys) {
        if (saved[k] === undefined) delete process.env[k]
        else process.env[k] = saved[k]
      }
    }
  })

  it('fences zombie workers when completeJob returns false and keeps completed jobs on mailer errors', async () => {
    const memQueue = new InMemoryAuditJobQueueStore()
    const driver = new DatabaseQueueDriver(memQueue, { redactionServerKey: TEST_HMAC_KEY })
    const reaper = new StaleLockReaper(new InMemoryStaleLockReaperRepository(memQueue.jobs), {
      staleLockTimeoutMs: 1000,
    })
    const completionRepo = new InMemoryScanCompletionRepository()
    completionRepo.executions.set('scan-zombie-1', {
      id: 'scan-zombie-1',
      workspaceId: 'ws-1',
      targetId: 't-1',
      targetLabel: 'demo-target',
      jurisdiction: 'AU',
      recipientEmail: 'owner@gotchaslop.test',
      recipientName: null,
      status: 'running',
      completedAt: null,
      summary: null,
    })
    const mailer = new InMemoryScanCompletedMailer()
    const completionService = new ScanCompletionService(completionRepo, mailer, {
      redactionServerKey: TEST_HMAC_KEY,
    })

    const { jobId } = await driver.enqueue(
      makeJobPayload({ scanExecutionId: 'scan-zombie-1', workspaceId: 'ws-1' })
    )
    const logs = []
    const loop = new AuditWorkerLoop(driver, reaper, {
      workerId: 'zombie-worker',
      concurrency: 1,
      completionService,
      logger: {
        info: (msg) => logs.push({ level: 'info', msg }),
        error: (msg) => logs.push({ level: 'error', msg }),
      },
      processor: async () => {
        // Simulate lock stolen / reaped while processor ran
        const job = memQueue.jobs.get(jobId)
        job.lockedBy = 'other-worker'
        return {
          targetStatus: 'completed',
          countsByClassification: { observed_fact: 1 },
          countsBySeverity: { high: 1 },
        }
      },
    })

    const cycle = await loop.runOnce()
    assert.equal(cycle.claimedCount, 1)
    assert.equal(cycle.completedCount, 0)
    assert.equal(cycle.failedCount, 1)
    assert.equal(mailer.sentEmails.length, 0, 'Zombie worker must not dispatch completion mail')
    assert.equal(completionRepo.executions.get('scan-zombie-1')?.status, 'running')
    assert.ok(logs.some((l) => l.msg.includes('audit_job_lock_lost') && l.msg.includes(jobId)))

    // Post-commit mailer failure must log error without failing the already-completed job
    const mailQueue = new InMemoryAuditJobQueueStore()
    const mailDriver = new DatabaseQueueDriver(mailQueue, { redactionServerKey: TEST_HMAC_KEY })
    completionRepo.executions.set('scan-mail-fail', {
      id: 'scan-mail-fail',
      workspaceId: 'ws-2',
      targetId: 't-2',
      targetLabel: 'demo-target-2',
      jurisdiction: 'AU',
      recipientEmail: 'owner@gotchaslop.test',
      recipientName: null,
      status: 'running',
      completedAt: null,
      summary: null,
    })
    const failingMailer = {
      async sendScanCompleted() {
        throw new Error('smtp_unavailable')
      },
    }
    const mailFailService = new ScanCompletionService(completionRepo, failingMailer, {
      redactionServerKey: TEST_HMAC_KEY,
    })
    const { jobId: mailJobId } = await mailDriver.enqueue(
      makeJobPayload({ scanExecutionId: 'scan-mail-fail', workspaceId: 'ws-2' })
    )
    const mailLogs = []
    const mailLoop = new AuditWorkerLoop(mailDriver, reaper, {
      workerId: 'healthy-worker',
      concurrency: 1,
      completionService: mailFailService,
      logger: {
        info: (msg) => mailLogs.push({ level: 'info', msg }),
        error: (msg) => mailLogs.push({ level: 'error', msg }),
      },
      processor: async () => ({
        targetStatus: 'completed',
        countsByClassification: {},
        countsBySeverity: {},
      }),
    })
    const mailCycle = await mailLoop.runOnce()
    assert.equal(mailCycle.completedCount, 1)
    assert.equal(mailQueue.jobs.get(mailJobId)?.status, 'completed')
    assert.ok(
      mailLogs.some(
        (l) =>
          l.level === 'error' &&
          l.msg.includes('scan_completion_notification_failed') &&
          l.msg.includes(mailJobId) &&
          l.msg.includes('scan-mail-fail')
      )
    )

    // Recovery failJob failure inside catch must be logged without throwing an unhandled rejection
    const recoveryDriver = new DatabaseQueueDriver(new InMemoryAuditJobQueueStore(), {
      redactionServerKey: TEST_HMAC_KEY,
    })
    await recoveryDriver.enqueue(makeJobPayload({ scanExecutionId: 'scan-rec-fail', workspaceId: 'ws-3' }))
    recoveryDriver.failJob = async () => {
      throw new Error('db_recovery_unavailable')
    }
    const recoveryLogs = []
    const recoveryLoop = new AuditWorkerLoop(recoveryDriver, reaper, {
      workerId: 'recovery-worker',
      concurrency: 1,
      completionService,
      logger: {
        info: (msg) => recoveryLogs.push({ level: 'info', msg }),
        error: (msg) => recoveryLogs.push({ level: 'error', msg }),
      },
      processor: async () => {
        throw new Error('processor_boom')
      },
    })
    const recoveryCycle = await recoveryLoop.runOnce()
    assert.equal(recoveryCycle.claimedCount, 1)
    assert.equal(recoveryCycle.failedCount, 1)
    assert.ok(
      recoveryLogs.some(
        (l) => l.level === 'error' && l.msg.includes('audit_job_recovery_failed')
      )
    )
  })

  it('routes exhausted stale locks through ScanCompletionService and drains active cycle on stop()', async () => {
    const memQueue = new InMemoryAuditJobQueueStore()
    const driver = new DatabaseQueueDriver(memQueue, { redactionServerKey: TEST_HMAC_KEY })
    const reaper = new StaleLockReaper(new InMemoryStaleLockReaperRepository(memQueue.jobs), {
      staleLockTimeoutMs: 1000,
    })
    const staleAt = new Date(Date.now() - 60_000)
    memQueue.jobs.set('stale-exhausted-1', {
      id: 'stale-exhausted-1',
      workspaceId: 'ws-stale',
      scanExecutionId: 'scan-stale-exhausted',
      status: 'running',
      payload: makeJobPayload({
        workspaceId: 'ws-stale',
        scanExecutionId: 'scan-stale-exhausted',
      }),
      attempts: 3,
      maxAttempts: 3,
      lockedAt: staleAt,
      lockedBy: 'dead-worker',
      availableAt: staleAt,
      lastError: null,
      createdAt: staleAt,
      updatedAt: staleAt,
    })

    const completionRepo = new InMemoryScanCompletionRepository()
    completionRepo.executions.set('scan-stale-exhausted', {
      id: 'scan-stale-exhausted',
      workspaceId: 'ws-stale',
      targetId: 't-stale',
      targetLabel: 'stale-target',
      jurisdiction: 'AU',
      recipientEmail: 'owner@gotchaslop.test',
      recipientName: null,
      status: 'running',
      completedAt: null,
      summary: null,
    })
    const mailer = new InMemoryScanCompletedMailer()
    const completionService = new ScanCompletionService(completionRepo, mailer, {
      redactionServerKey: TEST_HMAC_KEY,
    })
    const logs = []
    const loop = new AuditWorkerLoop(driver, reaper, {
      workerId: 'reaper-worker',
      concurrency: 1,
      completionService,
      logger: {
        info: (msg) => logs.push({ level: 'info', msg }),
        error: (msg) => logs.push({ level: 'error', msg }),
      },
      processor: async () => ({
        targetStatus: 'completed',
        countsByClassification: {},
        countsBySeverity: {},
      }),
    })

    const cycle = await loop.runOnce()
    assert.deepEqual(cycle.reaped.exhaustedScanExecutionIds, ['scan-stale-exhausted'])
    assert.equal(completionRepo.executions.get('scan-stale-exhausted')?.status, 'failed_recoverable')
    assert.equal(mailer.sentEmails.length, 1)
    assert.ok(logs.some((l) => l.msg.includes('stale_lock_reaped') && l.msg.includes('ws-stale')))

    // Verify stop() drains an active poll cycle that is mid-claim
    let releaseClaim
    const claimGate = new Promise((resolve) => {
      releaseClaim = resolve
    })
    let jobStarted = false
    let jobFinished = false
    const slowDriver = {
      async claimNextJob(workerId, opts) {
        await claimGate
        return driver.claimNextJob(workerId, opts)
      },
      completeJob: (id, workerId) => driver.completeJob(id, workerId),
      failJob: (id, workerId, err, opts) => driver.failJob(id, workerId, err, opts),
    }
    completionRepo.executions.set('scan-drain-1', {
      id: 'scan-drain-1',
      workspaceId: 'ws-drain',
      targetId: 't-drain',
      targetLabel: 'drain-target',
      jurisdiction: 'AU',
      recipientEmail: 'owner@gotchaslop.test',
      recipientName: null,
      status: 'queued',
      completedAt: null,
      summary: null,
    })
    await driver.enqueue(makeJobPayload({ scanExecutionId: 'scan-drain-1', workspaceId: 'ws-drain' }))

    const drainLoop = new AuditWorkerLoop(slowDriver, reaper, {
      workerId: 'drain-worker',
      concurrency: 1,
      pollIntervalMs: 50,
      completionService,
      processor: async () => {
        jobStarted = true
        await new Promise((r) => setTimeout(r, 20))
        jobFinished = true
        return {
          targetStatus: 'completed',
          countsByClassification: {},
          countsBySeverity: {},
        }
      },
    })

    const startPromise = drainLoop.start()
    await new Promise((r) => setTimeout(r, 20))
    const stopPromise = drainLoop.stop()
    releaseClaim()
    await Promise.all([startPromise, stopPromise])
    assert.equal(jobStarted, true)
    assert.equal(jobFinished, true)
    assert.equal(drainLoop.activeJobCount, 0)
  })
})

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

function makeSyntheticEvidence(overrides = {}) {
  return {
    status: 'ok',
    targetUrl: 'http://demo-vibe-saas:4173',
    finalUrl: 'http://demo-vibe-saas:4173/',
    statusCode: 200,
    responseHeaders: { 'content-type': 'text/html' },
    title: 'Vibe SaaS Demo',
    renderedHtml:
      '<html><body><h1>100% Free Forever</h1><form><input type="checkbox" checked /> Subscribe to marketing emails</form></body></html>',
    domText: '100% Free Forever Subscribe to marketing emails',
    scriptUrls: ['http://demo-vibe-saas:4173/assets/app.js'],
    sourceMapUrls: [],
    scriptChunks: [
      {
        url: 'http://demo-vibe-saas:4173/assets/app.js',
        status: 200,
        contentType: 'application/javascript',
        body: `const stripe = "${RAW_STRIPE}"; const supa = "${RAW_JWT}";`,
      },
    ],
    sourceMapChunks: [],
    cookies: [
      {
        name: 'session_id',
        value: 'super_secret_cookie_value_123456',
        domain: 'demo-vibe-saas',
        path: '/',
        httpOnly: false,
        secure: false,
        sameSite: 'Lax',
      },
    ],
    localStorage: { authToken: RAW_JWT },
    sessionStorage: {},
    thirdPartyRequests: [
      {
        url: 'https://www.google-analytics.com/g/collect?v=2',
        resourceType: 'fetch',
        method: 'POST',
        status: 200,
      },
    ],
    blockedRequests: [],
    axeFindings: [],
    ...overrides,
  }
}

describe('K07 G1 Final Review Blocker Regression Tests', () => {
  it('generates valid Postgres UUIDs for runAuPocAudit findings while preserving findingKey, secretFingerprints, and rule provenance', async () => {
    const audit = runAuPocAudit({
      evidence: makeSyntheticEvidence(),
      targetId: '22222222-2222-4222-8222-222222222222',
      serverKey: TEST_HMAC_KEY,
      privacyPageStatus: 404,
      repoConnected: false,
    })

    assert.equal(audit.status, 'completed')
    assert.ok(audit.findings.length >= 2, 'Expected real AU PoC rules to emit findings')

    const secretFinding = audit.findings.find(
      (f) => Array.isArray(f.secretFingerprints) && f.secretFingerprints.length >= 2
    )
    assert.ok(secretFinding, 'Expected a secret-leak finding with multiple secretFingerprints')
    assert.ok(!UUID_REGEX.test(secretFinding.id), 'Audit engine finding.id should be a non-UUID key')

    const longTitleFinding = {
      ...audit.findings[0],
      title: 'A'.repeat(320),
    }

    const repo = new InMemoryFindingPersistenceRepository()
    const service = new FindingPersistenceService(repo)
    const persisted = await service.persistFindings({
      workspaceId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      scanExecutionId: '11111111-1111-4111-8111-111111111111',
      targetId: '22222222-2222-4222-8222-222222222222',
      findings: [...audit.findings, longTitleFinding],
      redactionServerKey: TEST_HMAC_KEY,
    })

    assert.equal(persisted.length, audit.findings.length + 1)
    for (const row of persisted) {
      assert.match(row.id, UUID_REGEX, `Expected valid UUID id, got ${row.id}`)
      assert.ok(row.title.length <= 255, `Expected title <= 255 chars, got ${row.title.length}`)
      assert.ok(typeof row.redactedEvidence.findingKey === 'string' && row.redactedEvidence.findingKey.length > 0)
      const ruleMeta = row.redactedEvidence.rule
      assert.ok(ruleMeta && typeof ruleMeta === 'object')
      assert.equal(ruleMeta.id, row.ruleId)
      assert.equal(ruleMeta.version, row.ruleVersion)
      assert.ok(typeof ruleMeta.sourceCitation === 'string' && ruleMeta.sourceCitation.length > 0)
      assert.ok(typeof ruleMeta.sourceEffectiveDate === 'string')
      assert.equal(ruleMeta.jurisdiction, 'AU')
      assert.ok(Array.isArray(ruleMeta.exclusions))
      assert.ok(typeof ruleMeta.evidenceBoundary === 'string')
      assert.ok(Array.isArray(row.redactedEvidence.secretFingerprints))
    }

    const persistedSecretRow = persisted.find(
      (row) => row.redactedEvidence.findingKey === secretFinding.id
    )
    assert.ok(persistedSecretRow)
    assert.ok(
      persistedSecretRow.redactedEvidence.secretFingerprints.length >=
        secretFinding.secretFingerprints.length
    )
    for (const fp of secretFinding.secretFingerprints) {
      assert.ok(persistedSecretRow.redactedEvidence.secretFingerprints.includes(fp))
    }
    assert.ok(persistedSecretRow.redactedEvidence.redactedEvidence)
  })

  it('buildDefaultAuditProcessor mints dev showcase harness, probes /privacy, runs runAuPocAudit, persists findings, and returns real counts', async () => {
    const artifactStore = new InMemoryArtifactStore()
    const findingRepo = new InMemoryFindingPersistenceRepository()
    const findingPersistence = new FindingPersistenceService(findingRepo)

    let capturedCollectorOptions = null
    let probedPrivacyUrl = null
    let probedPrivacyOptions = null
    let auditCalled = false

    const processor = buildDefaultAuditProcessor(artifactStore, findingPersistence, {
      nodeEnv: 'development',
      redactionServerKey: TEST_HMAC_KEY,
      dnsLookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
      collectUrlFn: async (_url, opts) => {
        capturedCollectorOptions = opts ?? null
        return makeSyntheticEvidence()
      },
      safeFetchFn: async (url, opts) => {
        probedPrivacyUrl = url
        probedPrivacyOptions = opts ?? null
        return {
          url,
          finalUrl: url,
          status: 404,
          headers: {},
          body: 'Not Found',
          pinnedIp: '127.0.0.1',
          redirectCount: 0,
        }
      },
      runAuPocAuditFn: (input) => {
        auditCalled = true
        return runAuPocAudit(input)
      },
    })

    const result = await processor({
      id: 'job-proc-1',
      workspaceId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      scanExecutionId: '11111111-1111-4111-8111-111111111111',
      payload: makeJobPayload({ targetUrl: 'http://demo-vibe-saas:4173' }),
      attempts: 1,
      maxAttempts: 3,
      lockedAt: new Date(),
      lockedBy: 'worker-1',
    })

    assert.equal(auditCalled, true)
    assert.equal(result.targetStatus, 'completed')
    assert.ok(capturedCollectorOptions?.proxyOptions?.harnessToken)
    assert.ok(capturedCollectorOptions?.proxyOptions?.harnessSecret)
    assert.equal(probedPrivacyUrl, 'http://demo-vibe-saas:4173/privacy')
    assert.ok(probedPrivacyOptions?.harnessToken)
    assert.ok(findingRepo.findings.length > 0, 'Expected findings to be persisted')
    assert.equal(findingRepo.artifactRefs.length, 1)

    const totalByClass = Object.values(result.countsByClassification).reduce((a, b) => a + b, 0)
    const totalBySeverity = Object.values(result.countsBySeverity).reduce((a, b) => a + b, 0)
    assert.equal(totalByClass, findingRepo.findings.length)
    assert.equal(totalBySeverity, findingRepo.findings.length)
    assert.equal(result.summaryExtra?.privacyPageStatus, 404)
  })

  it('wires POST /targets/:id/scans and ScanDispatchService enforces TargetAuthorityGuard before enqueueing', async () => {
    const routesSource = readFileSync(path.join(webRoot, 'start', 'routes.ts'), 'utf8')
    const controllerSource = readFileSync(
      path.join(webRoot, 'app', 'scans', 'controllers', 'scans_controller.ts'),
      'utf8'
    )
    assert.match(
      routesSource,
      /router\.post\('\/targets\/:id\/scans',\s*\[ScansController,\s*'store'\]\)\.use\(scanDispatchThrottle\)/
    )
    assert.doesNotMatch(controllerSource, /playwright/)

    const wsId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    const showcaseTargetId = '22222222-2222-4222-8222-222222222222'
    const unverifiedExternalId = '33333333-3333-4333-8333-333333333333'
    const targets = new Map([
      [
        showcaseTargetId,
        {
          id: showcaseTargetId,
          workspaceId: wsId,
          url: 'http://demo-vibe-saas:4173',
          kind: 'synthetic_showcase',
          verificationStatus: 'pre_authorized',
          demoSlug: 'demos/vibe-saas-broken',
        },
      ],
      [
        unverifiedExternalId,
        {
          id: unverifiedExternalId,
          workspaceId: wsId,
          url: 'https://example.com',
          kind: 'external_url',
          verificationStatus: 'unverified',
          demoSlug: null,
        },
      ],
    ])
    const guard = new TargetAuthorityGuard(
      {
        async findTargetById(id) {
          return targets.get(id) ?? null
        },
        async listVerificationsForTarget() {
          return []
        },
      },
      { externalOnboardingEnabled: false }
    )
    const dispatchRepo = new InMemoryScanDispatchRepository()
    const memQueue = new InMemoryAuditJobQueueStore()
    const queueDriver = new DatabaseQueueDriver(memQueue, { redactionServerKey: TEST_HMAC_KEY })
    const dispatcher = new ScanDispatchService(guard, dispatchRepo, queueDriver)

    // Unauthorized external target fails closed without creating execution or job
    const denied = await dispatcher.dispatchScan({
      workspaceId: wsId,
      targetId: unverifiedExternalId,
      jurisdiction: 'AU',
    })
    assert.equal(denied.ok, false)
    assert.equal(denied.status, 403)
    assert.equal(denied.error, 'unverified_external_target')
    assert.equal(dispatchRepo.executions.length, 0)
    assert.equal(memQueue.jobs.size, 0)

    // Authorized showcase target creates queued scan_execution and enqueues job
    const accepted = await dispatcher.dispatchScan({
      workspaceId: wsId,
      targetId: showcaseTargetId,
    })
    assert.equal(accepted.ok, true)
    assert.equal(accepted.status, 'queued')
    assert.match(accepted.scanExecutionId, UUID_REGEX)
    assert.match(accepted.jobId, UUID_REGEX)
    assert.equal(dispatchRepo.executions.length, 1)
    assert.equal(dispatchRepo.executions[0].jurisdiction, 'AU')
    assert.equal(memQueue.jobs.size, 1)

    // PurgeService cancels active queued job before deleting S3/DB records
    const cancelledIds = []
    const artifactStore = new InMemoryArtifactStore()
    const purgeState = {
      targets: new Map([[showcaseTargetId, { id: showcaseTargetId, workspaceId: wsId }]]),
      scanExecutions: new Map([
        [
          accepted.scanExecutionId,
          { id: accepted.scanExecutionId, workspaceId: wsId, targetId: showcaseTargetId },
        ],
      ]),
      artifactRefs: [],
      findings: [],
      auditJobs: [
        { id: accepted.jobId, workspaceId: wsId, scanExecutionId: accepted.scanExecutionId },
      ],
      deletionEvents: [],
    }
    const purgeService = new PurgeService(new InMemoryPurgeRepository(purgeState), artifactStore, {
      queueDriver: {
        async cancel(scanExecutionId) {
          cancelledIds.push(scanExecutionId)
          await queueDriver.cancel(scanExecutionId)
        },
      },
    })
    const purgeOutcome = await purgeService.purgeScan({
      workspaceId: wsId,
      scanExecutionId: accepted.scanExecutionId,
    })
    assert.equal(purgeOutcome.ok, true)
    assert.deepEqual(cancelledIds, [accepted.scanExecutionId])
    assert.equal(memQueue.jobs.get(accepted.jobId)?.status, 'cancelled')
  })
})
