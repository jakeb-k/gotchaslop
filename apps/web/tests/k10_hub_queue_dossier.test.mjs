import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { InMemoryAuditsHubRepository } from '../build/app/audits/repositories/audits_hub_repository.js'
import { AuditsHubService } from '../build/app/audits/services/audits_hub_service.js'
import AuditsController from '../build/app/controllers/audits_controller.js'
import DispositionsController from '../build/app/dispositions/controllers/dispositions_controller.js'
import { InMemoryDispositionRepository } from '../build/app/dispositions/repositories/disposition_repository.js'
import { DispositionService } from '../build/app/dispositions/services/disposition_service.js'
import { DISPOSITION_STATUSES } from '../build/app/dispositions/types.js'
import { createDispositionValidator } from '../build/app/dispositions/validators/disposition_validator.js'
import { buildDefaultAuditProcessor } from '../build/app/scans/services/default_audit_processor.js'
import {
  FindingPersistenceService,
  InMemoryFindingPersistenceRepository,
} from '../build/app/scans/services/finding_persistence_service.js'
import { InMemoryArtifactStore } from '../build/app/scans/storage/artifact_store.js'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)
const webRoot = path.resolve(__dirname, '..')

const TEST_HMAC_KEY = 'k10-test-redaction-server-key-123456'
const RAW_STRIPE = 'sk_live_gotchaslop_k10_secret_987654321'
const RAW_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.k10SignaturePayload999'

function collectSourceFiles(dir) {
  const out = []
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry)
    if (statSync(full).isDirectory()) {
      out.push(...collectSourceFiles(full))
    } else if (/\.(ts|tsx|js|mjs)$/.test(entry)) {
      out.push(full)
    }
  }
  return out
}

function makeSyntheticEvidence(overrides = {}) {
  return {
    status: 'ok',
    targetUrl: 'http://demo-vibe-saas:4173',
    finalUrl: 'http://demo-vibe-saas:4173/',
    statusCode: 200,
    responseHeaders: { 'content-type': 'text/html' },
    title: 'Vibe SaaS Demo',
    renderedHtml:
      '<html><body><h1>100% Free Forever — 100% guaranteed zero risk</h1><form><input type="checkbox" checked /> Subscribe to marketing emails</form></body></html>',
    domText: '100% Free Forever — 100% guaranteed zero risk Subscribe to marketing emails',
    scriptUrls: ['http://demo-vibe-saas:4173/assets/app.js'],
    sourceMapUrls: [],
    scriptChunks: [
      {
        url: 'http://demo-vibe-saas:4173/assets/app.js',
        status: 200,
        contentType: 'application/javascript',
        body: `const stripe = "${RAW_STRIPE}";`,
      },
    ],
    sourceMapChunks: [],
    cookies: [
      {
        name: 'session_id',
        value: 'cookie_val_k10_secret_12345',
        domain: 'demo-vibe-saas',
        path: '/',
        httpOnly: false,
        secure: false,
        sameSite: 'Lax',
      },
    ],
    localStorage: { token: RAW_JWT },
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

describe('K10 DispositionService (C11)', () => {
  it('records all 4 valid disposition statuses with actor attribution and enforces workspace IDOR & input bounds', async () => {
    const repo = new InMemoryDispositionRepository()
    const wsOwner = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    const wsOther = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
    const findingId = '11111111-1111-4111-8111-111111111111'
    const missingFindingId = '22222222-2222-4222-8222-222222222222'

    repo.findings.set(findingId, {
      id: findingId,
      workspaceId: wsOwner,
      scanExecutionId: '33333333-3333-4333-8333-333333333333',
    })

    const service = new DispositionService(repo)

    for (const status of DISPOSITION_STATUSES) {
      const saved = await service.recordDisposition({
        workspaceId: wsOwner,
        findingId,
        disposition: status,
        rationale: `  Reviewed as ${status} for test verification.  `,
        actorUserId: 42,
      })
      assert.equal(saved.ok, true)
      if (saved.ok) {
        assert.equal(saved.disposition.disposition, status)
        assert.equal(saved.disposition.actorUserId, 42)
        assert.equal(saved.disposition.rationale, `Reviewed as ${status} for test verification.`)
      }
    }

    const listed = await service.listDispositionsForFinding({ workspaceId: wsOwner, findingId })
    assert.equal(listed.ok, true)
    if (listed.ok) {
      assert.equal(listed.dispositions.length, 4)
    }

    // Cross-workspace IDOR must fail closed with 403 on write and read
    const idorWrite = await service.recordDisposition({
      workspaceId: wsOther,
      findingId,
      disposition: 'false_positive',
      rationale: 'Attempting cross-workspace modification',
      actorUserId: 99,
    })
    assert.deepEqual(idorWrite, { ok: false, status: 403, error: 'forbidden_workspace' })

    const idorRead = await service.listDispositionsForFinding({ workspaceId: wsOther, findingId })
    assert.deepEqual(idorRead, { ok: false, status: 403, error: 'forbidden_workspace' })

    // Missing finding returns 404
    const notFound = await service.recordDisposition({
      workspaceId: wsOwner,
      findingId: missingFindingId,
      disposition: 'false_positive',
      rationale: 'Does not exist',
      actorUserId: 42,
    })
    assert.deepEqual(notFound, { ok: false, status: 404, error: 'finding_not_found' })

    // Invalid status rejected
    const badStatus = await service.recordDisposition({
      workspaceId: wsOwner,
      findingId,
      disposition: 'ignored_forever',
      rationale: 'Unsupported status',
      actorUserId: 42,
    })
    assert.deepEqual(badStatus, { ok: false, status: 422, error: 'invalid_disposition_status' })

    // Empty / whitespace / >2000 rationale rejected
    const emptyRationale = await service.recordDisposition({
      workspaceId: wsOwner,
      findingId,
      disposition: 'withdrawn',
      rationale: '   ',
      actorUserId: 42,
    })
    assert.deepEqual(emptyRationale, { ok: false, status: 422, error: 'invalid_rationale' })

    const tooLongRationale = await service.recordDisposition({
      workspaceId: wsOwner,
      findingId,
      disposition: 'withdrawn',
      rationale: 'x'.repeat(2001),
      actorUserId: 42,
    })
    assert.deepEqual(tooLongRationale, { ok: false, status: 422, error: 'invalid_rationale' })

    // Missing actor rejected
    const missingActor = await service.recordDisposition({
      workspaceId: wsOwner,
      findingId,
      disposition: 'withdrawn',
      rationale: 'Valid text',
      actorUserId: null,
    })
    assert.deepEqual(missingActor, { ok: false, status: 403, error: 'actor_required' })

    // Raw secrets in rationale are redacted before persistence
    const scrubbed = await service.recordDisposition({
      workspaceId: wsOwner,
      findingId,
      disposition: 'needs_expert_review',
      rationale: `Checked key ${RAW_STRIPE} in bundle`,
      actorUserId: 42,
    })
    assert.equal(scrubbed.ok, true)
    if (scrubbed.ok) {
      assert.ok(!scrubbed.disposition.rationale.includes(RAW_STRIPE))
      assert.ok(repo.dispositions.every((d) => !d.rationale.includes(RAW_STRIPE)))
    }
  })
})

describe('K10 AuditsHubService (C11, D07, K10)', () => {
  function seedHubRepo() {
    const repo = new InMemoryAuditsHubRepository()
    const wsId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    const otherWsId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
    const targetId = '11111111-1111-4111-8111-111111111111'
    const scanId = '22222222-2222-4222-8222-222222222222'
    const blockedScanId = '33333333-3333-4333-8333-333333333333'

    repo.workspaces.set(wsId, { id: wsId, name: 'Vibe Studio', slug: 'vibe-studio' })
    repo.targets.set(targetId, {
      id: targetId,
      workspaceId: wsId,
      url: 'http://demo-vibe-saas:4173',
      kind: 'synthetic_showcase',
      verificationStatus: 'pre_authorized',
      demoSlug: 'demos/vibe-saas-broken',
      createdAt: '2026-12-01T10:00:00.000Z',
    })
    repo.repoBindings.push({
      targetId,
      workspaceId: wsId,
      token: 'github:vibe-maker/saas-app@main#inst=99',
    })
    repo.scans.set(scanId, {
      id: scanId,
      workspaceId: wsId,
      targetId,
      jurisdiction: 'US-CA',
      status: 'completed',
      startedAt: '2026-12-02T10:00:00.000Z',
      completedAt: '2026-12-02T10:01:00.000Z',
      createdAt: '2026-12-02T10:00:00.000Z',
      summary: { composedProfiles: ['US-Federal', 'US-CA'], privacyPageStatus: 404 },
    })
    repo.scans.set(blockedScanId, {
      id: blockedScanId,
      workspaceId: wsId,
      targetId,
      jurisdiction: 'AU',
      status: 'incomplete_blocked_by_control',
      startedAt: '2026-12-01T09:00:00.000Z',
      completedAt: '2026-12-01T09:00:10.000Z',
      createdAt: '2026-12-01T09:00:00.000Z',
      summary: { controlReason: 'captcha_challenge' },
    })

    // Seed 4 findings across the 4 finding classifications + dirty raw secret strings to test defensive scrubbing
    repo.findings.push(
      {
        id: 'f-obs-1',
        workspaceId: wsId,
        scanExecutionId: scanId,
        ruleId: 'au-client-secret',
        ruleVersion: '1.0.0',
        classification: 'observed_fact',
        severity: 'critical',
        title: `Exposed secret ${RAW_STRIPE}`,
        summary: `Client script contained ${RAW_JWT}`,
        redactedEvidence: {
          evidenceSnippet: `const key = "${RAW_STRIPE}"`,
          location: 'assets/app.js',
          rule: {
            sourceCitation: 'OWASP Secrets',
            sourceEffectiveDate: '2026-01-01',
            jurisdiction: 'US-CA',
            evidenceBoundary: 'Public JS bundle',
            exclusions: [],
          },
          secretFingerprints: ['fp-pending-1', 'fp-attested-1'],
        },
        secretFingerprintHmac: 'fp-pending-1',
        createdAt: '2026-12-02T10:00:30.000Z',
      },
      {
        id: 'f-cond-1',
        workspaceId: wsId,
        scanExecutionId: scanId,
        ruleId: 'us-ca-ccpa-trackers',
        ruleVersion: '1.0.0',
        classification: 'conditional_signal',
        severity: 'medium',
        title: 'Analytics script loaded before consent choice',
        summary: 'Third-party tracker fired on initial load.',
        redactedEvidence: {
          evidenceSnippet: 'google-analytics.com/g/collect',
          location: '/',
          rule: { sourceCitation: 'CCPA/CPRA', evidenceBoundary: 'Runtime network trace', exclusions: [] },
        },
        secretFingerprintHmac: null,
        createdAt: '2026-12-02T10:00:31.000Z',
      },
      {
        id: 'f-det-1',
        workspaceId: wsId,
        scanExecutionId: scanId,
        ruleId: 'us-ftc-ai-claims',
        ruleVersion: '1.0.0',
        classification: 'cannot_determine',
        severity: 'info',
        title: 'Marketing claim requires human substantiation check',
        summary: 'Automated check cannot verify substantiation.',
        redactedEvidence: {
          evidenceSnippet: '100% Free AI Powered',
          location: '/',
          rule: { sourceCitation: 'FTC Section 5', evidenceBoundary: 'DOM text', exclusions: [] },
        },
        secretFingerprintHmac: null,
        createdAt: '2026-12-02T10:00:32.000Z',
      },
      {
        id: 'f-not-1',
        workspaceId: wsId,
        scanExecutionId: scanId,
        ruleId: 'au-repo-checks-not-assessed',
        ruleVersion: '1.0.0',
        classification: 'not_assessed',
        severity: 'info',
        title: 'Static checks skipped',
        summary: 'Not assessed on earlier run.',
        redactedEvidence: {
          evidenceSnippet: 'Repo not scanned',
          rule: { sourceCitation: 'Scope Boundary', evidenceBoundary: 'Runtime only', exclusions: [] },
        },
        secretFingerprintHmac: null,
        createdAt: '2026-12-02T10:00:33.000Z',
      }
    )

    // One secret fingerprint already attested, one still pending
    repo.attestations.push({
      targetId,
      workspaceId: wsId,
      secretFingerprintHmac: 'fp-attested-1',
    })

    // Mark f-not-1 as not_applicable so openIssueCount excludes it
    repo.dispositions.push({
      id: 'disp-1',
      workspaceId: wsId,
      findingId: 'f-not-1',
      disposition: 'not_applicable',
      note: `Disposition note without raw ${RAW_STRIPE}`,
      actorUserId: 7,
      createdAt: '2026-12-02T10:05:00.000Z',
    })

    repo.remediationPlans.push({
      id: 'plan-1',
      workspaceId: wsId,
      scanExecutionId: scanId,
      findingId: 'f-obs-1',
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'low_deterministic',
      status: 'pr_opened',
      prUrl: 'https://github.com/vibe-maker/saas-app/pull/12',
      createdAt: '2026-12-02T10:02:00.000Z',
    })

    return { repo, wsId, otherWsId, targetId, scanId, blockedScanId }
  }

  it('builds Hub with geo-preload jurisdiction launcher, pending rotation count, Fix PR summary, and zero secret leakage', async () => {
    const { repo, wsId } = seedHubRepo()
    const service = new AuditsHubService(repo, { redactionServerKey: TEST_HMAC_KEY })

    const usCaHub = await service.getHubData({
      workspaceId: wsId,
      countryHeader: 'US',
      regionHeader: 'CA',
    })
    assert.equal(usCaHub.ok, true)
    if (!usCaHub.ok) return

    assert.equal(usCaHub.data.jurisdictionLauncher.defaultJurisdiction, 'US-CA')
    assert.equal(usCaHub.data.jurisdictionLauncher.defaultedToFallback, false)
    assert.match(usCaHub.data.jurisdictionLauncher.scopeBoundaryNote, /UI convenience only/)

    assert.equal(usCaHub.data.targets.length, 1)
    const target = usCaHub.data.targets[0]
    assert.equal(target.connectedRepo, 'vibe-maker/saas-app')
    assert.equal(target.openIssueCount, 3) // f-not-1 closed by not_applicable disposition
    assert.equal(target.pendingKeyRotationsCount, 1) // fp-pending-1 pending; fp-attested-1 attested
    assert.equal(target.fixPrSummary.prOpenedCount, 1)
    assert.equal(target.fixPrSummary.latestPrUrl, 'https://github.com/vibe-maker/saas-app/pull/12')

    const serializedHub = JSON.stringify(usCaHub.data)
    assert.ok(!serializedHub.includes(RAW_STRIPE))
    assert.ok(!serializedHub.includes(RAW_JWT))

    // Unknown country safely defaults to AU
    const fallbackHub = await service.getHubData({ workspaceId: wsId, countryHeader: 'DE' })
    assert.equal(fallbackHub.ok, true)
    if (fallbackHub.ok) {
      assert.equal(fallbackHub.data.jurisdictionLauncher.defaultJurisdiction, 'AU')
      assert.equal(fallbackHub.data.jurisdictionLauncher.defaultedToFallback, true)
    }
  })

  it('separates all 5 Dossier buckets, blocks cross-workspace access, and scrubs secrets', async () => {
    const { repo, wsId, otherWsId, targetId, scanId, blockedScanId } = seedHubRepo()
    const service = new AuditsHubService(repo, { redactionServerKey: TEST_HMAC_KEY })

    const dossier = await service.getScanDossierData({ workspaceId: wsId, scanExecutionId: scanId })
    assert.equal(dossier.ok, true)
    if (!dossier.ok) return

    assert.equal(dossier.data.buckets.observed_facts.length, 1)
    assert.equal(dossier.data.buckets.conditional_signals.length, 1)
    assert.equal(dossier.data.buckets.cannot_determine.length, 1)
    assert.equal(dossier.data.buckets.not_assessed.length, 1)
    assert.equal(dossier.data.buckets.blocked_by_target_control.length, 0)
    assert.equal(dossier.data.pendingKeyRotationsCount, 1)

    const serializedDossier = JSON.stringify(dossier.data)
    assert.ok(!serializedDossier.includes(RAW_STRIPE), 'Raw Stripe secret must never leak to Inertia')
    assert.ok(!serializedDossier.includes(RAW_JWT), 'Raw JWT must never leak to Inertia')

    const blockedDossier = await service.getScanDossierData({
      workspaceId: wsId,
      scanExecutionId: blockedScanId,
    })
    assert.equal(blockedDossier.ok, true)
    if (blockedDossier.ok) {
      assert.equal(blockedDossier.data.buckets.blocked_by_target_control.length, 1)
      assert.equal(
        blockedDossier.data.buckets.blocked_by_target_control[0].controlReason,
        'captcha_challenge'
      )
    }

    // Cross-workspace isolation checks on queue and dossier
    const forbiddenQueue = await service.getTargetQueueData({ workspaceId: otherWsId, targetId })
    assert.deepEqual(forbiddenQueue, { ok: false, status: 403, error: 'forbidden_workspace' })

    const forbiddenDossier = await service.getScanDossierData({
      workspaceId: otherWsId,
      scanExecutionId: scanId,
    })
    assert.deepEqual(forbiddenDossier, { ok: false, status: 403, error: 'forbidden_workspace' })

    const filteredQueue = await service.getTargetQueueData({
      workspaceId: wsId,
      targetId,
      classification: 'observed_fact',
    })
    assert.equal(filteredQueue.ok, true)
    if (filteredQueue.ok) {
      // Queue returns all issues for the selected scan while forwarding initial filters to the client
      assert.equal(filteredQueue.data.issues.length, 4)
      assert.equal(filteredQueue.data.filters.classification, 'observed_fact')
      assert.ok(filteredQueue.data.issues.some((i) => i.ruleId === 'au-client-secret'))
    }
  })

  it('retains newest remediation plan, preserves counts when a newer queued scan exists, validates prUrl scheme, and handles empty/404 states', async () => {
    const { repo, wsId, targetId, scanId } = seedHubRepo()
    // Push an older plan and a newer plan with a dangerous javascript: URL, plus a newer valid plan
    repo.remediationPlans.push(
      {
        id: 'plan-older',
        workspaceId: wsId,
        scanExecutionId: scanId,
        findingId: 'f-obs-1',
        confidenceLevel: 'low_heuristic',
        regressionRiskTier: 'high_manual',
        status: 'draft',
        prUrl: 'https://github.com/vibe-maker/saas-app/pull/1',
        createdAt: '2026-12-02T10:01:00.000Z',
      },
      {
        id: 'plan-newest',
        workspaceId: wsId,
        scanExecutionId: scanId,
        findingId: 'f-obs-1',
        confidenceLevel: 'high_deterministic_ast',
        regressionRiskTier: 'low_deterministic',
        status: 'merged',
        prUrl: 'https://github.com/vibe-maker/saas-app/pull/99',
        createdAt: '2026-12-02T10:10:00.000Z',
      },
      {
        id: 'plan-xss',
        workspaceId: wsId,
        scanExecutionId: scanId,
        findingId: 'f-cond-1',
        confidenceLevel: 'medium_heuristic',
        regressionRiskTier: 'medium_assisted',
        status: 'pr_opened',
        prUrl: 'javascript:alert(1)',
        createdAt: '2026-12-02T10:11:00.000Z',
      }
    )

    // Add a newer queued scan that has no findings yet
    const queuedScanId = '44444444-4444-4444-8444-444444444444'
    repo.scans.set(queuedScanId, {
      id: queuedScanId,
      workspaceId: wsId,
      targetId,
      jurisdiction: 'US-CA',
      status: 'queued',
      startedAt: null,
      completedAt: null,
      createdAt: '2026-12-03T10:00:00.000Z',
      summary: null,
    })

    const service = new AuditsHubService(repo, { redactionServerKey: TEST_HMAC_KEY })
    const hub = await service.getHubData({ workspaceId: wsId })
    assert.equal(hub.ok, true)
    if (hub.ok) {
      assert.equal(hub.data.targets[0].lastScan?.status, 'queued')
      assert.equal(hub.data.targets[0].openIssueCount, 3)
      // javascript: URL on newest plan-xss must be rejected so latestPrUrl falls back to https://.../pull/99
      assert.equal(
        hub.data.targets[0].fixPrSummary.latestPrUrl,
        'https://github.com/vibe-maker/saas-app/pull/99'
      )
    }

    const queue = await service.getTargetQueueData({ workspaceId: wsId, targetId })
    assert.equal(queue.ok, true)
    if (queue.ok) {
      assert.equal(queue.data.latestScan?.status, 'queued')
      assert.equal(queue.data.selectedScanId, scanId)
      assert.equal(queue.data.issues.length, 4)
      const obs = queue.data.issues.find((i) => i.id === 'f-obs-1')
      assert.equal(obs?.remediationPlan?.id, 'plan-newest')
      assert.equal(obs?.remediationPlan?.status, 'merged')
      const cond = queue.data.issues.find((i) => i.id === 'f-cond-1')
      assert.equal(cond?.remediationPlan?.prUrl, null)
    }

    // Empty workspace & 404 outcomes
    const emptyWsId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'
    repo.workspaces.set(emptyWsId, { id: emptyWsId, name: 'Empty WS', slug: 'empty-ws' })
    const emptyHub = await service.getHubData({ workspaceId: emptyWsId })
    assert.equal(emptyHub.ok, true)
    if (emptyHub.ok) {
      assert.equal(emptyHub.data.targets.length, 0)
      assert.equal(emptyHub.data.totals.openIssues, 0)
    }

    const missingTarget = await service.getTargetQueueData({
      workspaceId: wsId,
      targetId: '99999999-9999-4999-8999-999999999999',
    })
    assert.deepEqual(missingTarget, { ok: false, status: 404, error: 'target_not_found' })

    const missingScan = await service.getScanDossierData({
      workspaceId: wsId,
      scanExecutionId: '99999999-9999-4999-8999-999999999999',
    })
    assert.deepEqual(missingScan, { ok: false, status: 404, error: 'scan_not_found' })
  })
})

describe('K10 Worker Jurisdiction & Repo Analyzer Wiring', () => {
  it('runs runJurisdictionAudit for US-Federal, US-CA, and AU and merges static analyzeRepository findings', async () => {
    const tempRepoDir = mkdtempSync(path.join(os.tmpdir(), 'gotchaslop-k10-repo-'))
    try {
      mkdirSync(path.join(tempRepoDir, 'supabase', 'migrations'), { recursive: true })
      writeFileSync(
        path.join(tempRepoDir, 'package.json'),
        JSON.stringify({ name: 'vibe-app', dependencies: { '@supabase/supabase-js': '^2.0.0' } })
      )
      writeFileSync(
        path.join(tempRepoDir, 'supabase', 'migrations', '001_init.sql'),
        'CREATE TABLE public.orders (id uuid primary key, email text);'
      )

      for (const profile of ['US-Federal', 'US-CA', 'AU']) {
        const artifactStore = new InMemoryArtifactStore()
        const findingRepo = new InMemoryFindingPersistenceRepository()
        const findingPersistence = new FindingPersistenceService(findingRepo)

        const processor = buildDefaultAuditProcessor(artifactStore, findingPersistence, {
          nodeEnv: 'development',
          redactionServerKey: TEST_HMAC_KEY,
          repoPath: tempRepoDir,
          dnsLookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
          collectUrlFn: async () => makeSyntheticEvidence(),
          safeFetchFn: async (url) => ({
            url,
            finalUrl: url,
            status: 404,
            headers: {},
            body: 'Not Found',
            pinnedIp: '127.0.0.1',
            redirectCount: 0,
          }),
        })

        const result = await processor({
          id: `job-${profile}`,
          workspaceId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
          scanExecutionId: '11111111-1111-4111-8111-111111111111',
          payload: {
            scanExecutionId: '11111111-1111-4111-8111-111111111111',
            workspaceId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
            targetId: '22222222-2222-4222-8222-222222222222',
            targetUrl: 'http://demo-vibe-saas:4173',
            jurisdiction: profile,
            repositoryRef: { owner: 'vibe', repo: 'app', defaultBranch: 'main' },
            requestedAt: new Date().toISOString(),
          },
          attempts: 1,
          maxAttempts: 3,
          lockedAt: new Date(),
          lockedBy: 'worker-k10',
        })

        assert.equal(result.targetStatus, 'completed')
        assert.equal(result.summaryExtra?.jurisdiction, profile)
        assert.ok(result.summaryExtra?.repoFindingsCount > 0, `Expected repo findings for ${profile}`)
        assert.ok(result.summaryExtra?.runtimeFindingsCount > 0, `Expected runtime findings for ${profile}`)

        const persistedRules = new Set(findingRepo.findings.map((f) => f.ruleId))
        assert.ok(persistedRules.has('repo-supabase-rls-missing'), 'Expected merged static Supabase RLS finding')
        if (profile === 'US-CA') {
          assert.deepEqual(result.summaryExtra?.composedProfiles, ['US-Federal', 'US-CA'])
          assert.ok(persistedRules.has('us-ca-caloppa-privacy-policy'))
        } else if (profile === 'US-Federal') {
          assert.deepEqual(result.summaryExtra?.composedProfiles, ['US-Federal'])
          assert.ok(persistedRules.has('us-ftc-ai-claims'))
        } else {
          assert.deepEqual(result.summaryExtra?.composedProfiles, ['AU'])
          assert.ok(persistedRules.has('au-sec-client-secret-leak'))
        }
      }

      // Also verify custom analyzeRepositoryFn hook merges cleanly
      const customArtifactStore = new InMemoryArtifactStore()
      const customFindingRepo = new InMemoryFindingPersistenceRepository()
      let analyzeFnCalled = false
      const customProcessor = buildDefaultAuditProcessor(
        customArtifactStore,
        new FindingPersistenceService(customFindingRepo),
        {
          redactionServerKey: TEST_HMAC_KEY,
          collectUrlFn: async () => makeSyntheticEvidence(),
          safeFetchFn: async (url) => ({
            url,
            finalUrl: url,
            status: 200,
            headers: {},
            body: 'Privacy policy',
            pinnedIp: '127.0.0.1',
            redirectCount: 0,
          }),
          analyzeRepositoryFn: (input) => {
            analyzeFnCalled = true
            return {
              targetId: input.targetId,
              jurisdiction: input.jurisdiction ?? 'AU',
              platform: {
                builder: 'lovable',
                buildersDetected: ['lovable'],
                framework: 'vite_react',
                frameworksDetected: ['vite_react'],
                signals: [],
                hasCiWorkflows: false,
                testRunner: 'none',
              },
              findings: [
                {
                  id: 'repo-custom-1',
                  rule: {
                    id: 'repo-custom-check',
                    version: '1.0.0',
                    sourceCitation: 'C06',
                    sourceEffectiveDate: '2026-12-01',
                    jurisdiction: input.jurisdiction ?? 'AU',
                    exclusions: [],
                    evidenceBoundary: 'Static check',
                  },
                  classification: 'observed_fact',
                  severity: 'high',
                  title: 'Custom static finding',
                  summary: 'Merged from analyzeRepositoryFn.',
                  evidenceSnippet: 'src/env.ts:1',
                  location: 'src/env.ts:1',
                  confidenceLevel: 'high_deterministic_ast',
                  regressionRiskTier: 'low_deterministic',
                },
              ],
              redactedSecretCount: 0,
              scannedFileCount: 1,
              analyzerVersion: '1.0.0',
            }
          },
        }
      )

      await customProcessor({
        id: 'job-custom-repo',
        workspaceId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
        scanExecutionId: '11111111-1111-4111-8111-111111111111',
        payload: {
          scanExecutionId: '11111111-1111-4111-8111-111111111111',
          workspaceId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
          targetId: '22222222-2222-4222-8222-222222222222',
          targetUrl: 'https://example.com',
          jurisdiction: 'AU',
          repositoryRef: { owner: 'vibe', repo: 'app', defaultBranch: 'main' },
          requestedAt: new Date().toISOString(),
        },
        attempts: 1,
        maxAttempts: 3,
        lockedAt: new Date(),
        lockedBy: 'worker-k10',
      })

      assert.equal(analyzeFnCalled, true)
      assert.ok(customFindingRepo.findings.some((f) => f.ruleId === 'repo-custom-check'))
    } finally {
      rmSync(tempRepoDir, { recursive: true, force: true })
    }
  })

  it('enforces C06 not_assessed when repo analysis does not run, production repoPath/harness isolation, fail-fast key check, blocked status, and repo secret redaction', async () => {
    const baseJob = {
      id: 'job-boundary',
      workspaceId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      scanExecutionId: '11111111-1111-4111-8111-111111111111',
      payload: {
        scanExecutionId: '11111111-1111-4111-8111-111111111111',
        workspaceId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
        targetId: '22222222-2222-4222-8222-222222222222',
        targetUrl: 'http://demo-vibe-saas:4173',
        jurisdiction: 'AU',
        repositoryRef: { owner: 'vibe', repo: 'app', defaultBranch: 'main' },
        requestedAt: new Date().toISOString(),
      },
      attempts: 1,
      maxAttempts: 3,
      lockedAt: new Date(),
      lockedBy: 'worker-k10',
    }

    // 1. Missing REDACTION_HMAC_KEY / APP_KEY fails fast BEFORE collectUrlFn is invoked
    const prevHmac = process.env.REDACTION_HMAC_KEY
    const prevAppKey = process.env.APP_KEY
    delete process.env.REDACTION_HMAC_KEY
    delete process.env.APP_KEY
    let collectorCalledWhenNoKey = false
    try {
      const noKeyProcessor = buildDefaultAuditProcessor(
        new InMemoryArtifactStore(),
        new FindingPersistenceService(new InMemoryFindingPersistenceRepository()),
        {
          collectUrlFn: async () => {
            collectorCalledWhenNoKey = true
            return makeSyntheticEvidence()
          },
        }
      )
      await assert.rejects(() => noKeyProcessor(baseJob), /Missing redaction HMAC key/)
      assert.equal(collectorCalledWhenNoKey, false)
    } finally {
      if (prevHmac !== undefined) process.env.REDACTION_HMAC_KEY = prevHmac
      if (prevAppKey !== undefined) process.env.APP_KEY = prevAppKey
    }

    // 2. repositoryRef present without options.repoPath still emits not_assessed (repoConnected=false)
    const noRepoFindingRepo = new InMemoryFindingPersistenceRepository()
    const noRepoProcessor = buildDefaultAuditProcessor(
      new InMemoryArtifactStore(),
      new FindingPersistenceService(noRepoFindingRepo),
      {
        nodeEnv: 'development',
        redactionServerKey: TEST_HMAC_KEY,
        dnsLookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
        collectUrlFn: async () => makeSyntheticEvidence(),
        safeFetchFn: async (url) => ({
          url,
          finalUrl: url,
          status: 200,
          headers: {},
          body: 'Privacy policy',
          pinnedIp: '127.0.0.1',
          redirectCount: 0,
        }),
      }
    )
    await noRepoProcessor(baseJob)
    assert.ok(
      noRepoFindingRepo.findings.some((f) => f.classification === 'not_assessed'),
      'Expected not_assessed finding when static repo analysis did not run'
    )

    // 3. nodeEnv === 'production' ignores options.repoPath AND disables dev showcase harness
    let receivedCollectorOptions = 'unset'
    const prodFindingRepo = new InMemoryFindingPersistenceRepository()
    const prodProcessor = buildDefaultAuditProcessor(
      new InMemoryArtifactStore(),
      new FindingPersistenceService(prodFindingRepo),
      {
        nodeEnv: 'production',
        redactionServerKey: TEST_HMAC_KEY,
        repoPath: os.tmpdir(),
        dnsLookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
        collectUrlFn: async (_url, opts) => {
          receivedCollectorOptions = opts
          return makeSyntheticEvidence()
        },
        safeFetchFn: async (url) => ({
          url,
          finalUrl: url,
          status: 200,
          headers: {},
          body: 'Privacy policy',
          pinnedIp: '127.0.0.1',
          redirectCount: 0,
        }),
      }
    )
    const prodResult = await prodProcessor(baseJob)
    assert.equal(receivedCollectorOptions, undefined)
    assert.equal(prodResult.summaryExtra?.repoFindingsCount, 0)

    // 4. evidence.status === 'incomplete_blocked_by_control' maps cleanly
    const blockedProcessor = buildDefaultAuditProcessor(
      new InMemoryArtifactStore(),
      new FindingPersistenceService(new InMemoryFindingPersistenceRepository()),
      {
        nodeEnv: 'production',
        redactionServerKey: TEST_HMAC_KEY,
        collectUrlFn: async () =>
          makeSyntheticEvidence({
            status: 'incomplete_blocked_by_control',
            controlReason: 'waf_challenge',
          }),
        safeFetchFn: async (url) => ({
          url,
          finalUrl: url,
          status: 403,
          headers: {},
          body: 'Blocked',
          pinnedIp: '127.0.0.1',
          redirectCount: 0,
        }),
      }
    )
    const blockedResult = await blockedProcessor(baseJob)
    assert.equal(blockedResult.targetStatus, 'incomplete_blocked_by_control')
    assert.equal(blockedResult.summaryExtra?.controlReason, 'waf_challenge')

    // 5. Raw secrets in repo findings are redacted before persistence
    const secretRepoFindingRepo = new InMemoryFindingPersistenceRepository()
    const secretRepoProcessor = buildDefaultAuditProcessor(
      new InMemoryArtifactStore(),
      new FindingPersistenceService(secretRepoFindingRepo),
      {
        nodeEnv: 'development',
        redactionServerKey: TEST_HMAC_KEY,
        collectUrlFn: async () => makeSyntheticEvidence(),
        safeFetchFn: async (url) => ({
          url,
          finalUrl: url,
          status: 200,
          headers: {},
          body: 'Privacy policy',
          pinnedIp: '127.0.0.1',
          redirectCount: 0,
        }),
        analyzeRepositoryFn: (input) => ({
          targetId: input.targetId,
          jurisdiction: input.jurisdiction ?? 'AU',
          platform: {
            builder: 'cursor',
            buildersDetected: ['cursor'],
            framework: 'nextjs',
            frameworksDetected: ['nextjs'],
            signals: [],
            hasCiWorkflows: false,
            testRunner: 'none',
          },
          findings: [
            {
              id: 'repo-secret-1',
              rule: {
                id: 'repo-secret-leak',
                version: '1.0.0',
                sourceCitation: 'C06',
                sourceEffectiveDate: '2026-12-01',
                jurisdiction: 'AU',
                exclusions: [],
                evidenceBoundary: 'Static check',
              },
              classification: 'observed_fact',
              severity: 'critical',
              title: `Leaked key ${RAW_STRIPE}`,
              summary: `Found ${RAW_JWT}`,
              evidenceSnippet: `STRIPE=${RAW_STRIPE}`,
              location: 'src/config.ts:4',
              confidenceLevel: 'high_deterministic_ast',
              regressionRiskTier: 'low_deterministic',
            },
          ],
          redactedSecretCount: 1,
          scannedFileCount: 1,
          analyzerVersion: '1.0.0',
        }),
      }
    )
    await secretRepoProcessor(baseJob)
    const serializedPersisted = JSON.stringify(secretRepoFindingRepo.findings)
    assert.ok(!serializedPersisted.includes(RAW_STRIPE))
    assert.ok(!serializedPersisted.includes(RAW_JWT))
  })
})

describe('K10 DispositionsController, AuditsController & Validator Execution', () => {
  function makeMockResponse() {
    const res = {
      statusCode: 200,
      body: null,
      status(code) {
        this.statusCode = code
        return this
      },
      send(payload) {
        this.body = payload
        return { status: this.statusCode, body: payload }
      },
      ok(payload) {
        this.statusCode = 200
        this.body = payload
        return { status: 200, body: payload }
      },
      created(payload) {
        this.statusCode = 201
        this.body = payload
        return { status: 201, body: payload }
      },
      badRequest(payload) {
        this.statusCode = 400
        this.body = payload
        return { status: 400, body: payload }
      },
      forbidden(payload) {
        this.statusCode = 403
        this.body = payload
        return { status: 403, body: payload }
      },
    }
    return res
  }

  it('validates DispositionsController index/store (400, 403 IDOR, 404, 422 validator, 201/200)', async () => {
    const repo = new InMemoryDispositionRepository()
    const wsOwner = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    const wsOther = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
    const findingId = '11111111-1111-4111-8111-111111111111'
    const missingId = '22222222-2222-4222-8222-222222222222'
    repo.findings.set(findingId, {
      id: findingId,
      workspaceId: wsOwner,
      scanExecutionId: '33333333-3333-4333-8333-333333333333',
    })
    const service = new DispositionService(repo, { redactionServerKey: TEST_HMAC_KEY })
    const ownerController = new DispositionsController(service, async () => ({
      user: { id: 10 },
      workspace: { id: wsOwner },
    }))
    const otherController = new DispositionsController(service, async () => ({
      user: { id: 20 },
      workspace: { id: wsOther },
    }))

    // 400 malformed UUID
    const badUuidRes = makeMockResponse()
    await ownerController.index({
      auth: {},
      params: { id: 'not-a-uuid' },
      response: badUuidRes,
    })
    assert.equal(badUuidRes.statusCode, 400)
    assert.deepEqual(badUuidRes.body, { error: 'invalid_finding_id' })

    // 422 VineJS validator rejects invalid status and empty rationale
    await assert.rejects(() =>
      createDispositionValidator.validate({ disposition: 'bogus', rationale: 'ok' })
    )
    await assert.rejects(() =>
      createDispositionValidator.validate({ disposition: 'false_positive', rationale: '   ' })
    )

    // 201 valid POST via createDispositionValidator
    const createRes = makeMockResponse()
    await ownerController.store({
      auth: {},
      params: { id: findingId },
      request: {
        validateUsing: (validator) =>
          validator.validate({ disposition: 'false_positive', rationale: 'Confirmed safe.' }),
      },
      response: createRes,
    })
    assert.equal(createRes.statusCode, 201)
    assert.equal(createRes.body.disposition.disposition, 'false_positive')

    // 200 valid GET
    const listRes = makeMockResponse()
    await ownerController.index({
      auth: {},
      params: { id: findingId },
      response: listRes,
    })
    assert.equal(listRes.statusCode, 200)
    assert.equal(listRes.body.dispositions.length, 1)

    // 403 cross-workspace IDOR
    const idorRes = makeMockResponse()
    await otherController.store({
      auth: {},
      params: { id: findingId },
      request: {
        validateUsing: (validator) =>
          validator.validate({ disposition: 'withdrawn', rationale: 'IDOR attempt' }),
      },
      response: idorRes,
    })
    assert.equal(idorRes.statusCode, 403)
    assert.deepEqual(idorRes.body, { error: 'forbidden_workspace' })

    // 404 missing finding
    const notFoundRes = makeMockResponse()
    await ownerController.index({
      auth: {},
      params: { id: missingId },
      response: notFoundRes,
    })
    assert.equal(notFoundRes.statusCode, 404)
    assert.deepEqual(notFoundRes.body, { error: 'finding_not_found' })
  })

  it('validates AuditsController hub/queue/dossier (400 UUIDs, 403 IDOR, 404, geo-header & filter coercion)', async () => {
    const repo = new InMemoryAuditsHubRepository()
    const wsOwner = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    const wsOther = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
    const targetId = '11111111-1111-4111-8111-111111111111'
    const scanId = '22222222-2222-4222-8222-222222222222'
    repo.workspaces.set(wsOwner, { id: wsOwner, name: 'Owner WS', slug: 'owner-ws' })
    repo.targets.set(targetId, {
      id: targetId,
      workspaceId: wsOwner,
      url: 'https://app.example.com',
      kind: 'external_url',
      verificationStatus: 'verified',
      demoSlug: null,
      createdAt: '2026-12-01T00:00:00.000Z',
    })
    repo.scans.set(scanId, {
      id: scanId,
      workspaceId: wsOwner,
      targetId,
      jurisdiction: 'AU',
      status: 'completed',
      startedAt: '2026-12-02T00:00:00.000Z',
      completedAt: '2026-12-02T00:01:00.000Z',
      createdAt: '2026-12-02T00:00:00.000Z',
      summary: { composedProfiles: ['AU'] },
    })

    const hubService = new AuditsHubService(repo, { redactionServerKey: TEST_HMAC_KEY })
    const ownerCtrl = new AuditsController(hubService, async () => ({ id: wsOwner }))
    const otherCtrl = new AuditsController(hubService, async () => ({ id: wsOther }))

    let rendered = null
    const inertia = {
      render(page, props) {
        rendered = { page, props }
        return rendered
      },
    }

    // Hub constrains invalid geo-headers to undefined (falls back to AU)
    const hubRes = makeMockResponse()
    await ownerCtrl.hub({
      auth: {},
      request: {
        header: (name) => (name === 'x-vercel-ip-country' ? 'US;DROP TABLE' : undefined),
        accepts: () => 'html',
      },
      response: hubRes,
      inertia,
    })
    assert.equal(rendered.page, 'audits/hub')
    assert.equal(rendered.props.jurisdictionLauncher.defaultJurisdiction, 'AU')

    // Queue rejects malformed targetId and malformed scanId query param with 400
    const badTargetRes = makeMockResponse()
    await ownerCtrl.queue({
      auth: {},
      params: { id: 'bad-id' },
      request: { qs: () => ({}), accepts: () => 'json' },
      response: badTargetRes,
      inertia,
    })
    assert.equal(badTargetRes.statusCode, 400)

    const badScanQsRes = makeMockResponse()
    await ownerCtrl.queue({
      auth: {},
      params: { id: targetId },
      request: { qs: () => ({ scanId: 'not-a-uuid' }), accepts: () => 'json' },
      response: badScanQsRes,
      inertia,
    })
    assert.equal(badScanQsRes.statusCode, 400)
    assert.deepEqual(badScanQsRes.body, { error: 'invalid_scan_id' })

    // Queue coerces invalid filter enum params to 'all'
    const validQueueRes = makeMockResponse()
    await ownerCtrl.queue({
      auth: {},
      params: { id: targetId },
      request: {
        qs: () => ({ classification: 'invalid_enum', severity: 'high', dispositionStatus: 'bogus' }),
        accepts: () => 'html',
      },
      response: validQueueRes,
      inertia,
    })
    assert.equal(rendered.page, 'audits/queue')
    assert.deepEqual(rendered.props.filters, {
      classification: 'all',
      severity: 'high',
      dispositionStatus: 'all',
    })

    // Dossier 403 IDOR & 404 not found
    const idorDossierRes = makeMockResponse()
    await otherCtrl.dossier({
      auth: {},
      params: { id: scanId },
      request: { accepts: () => 'json' },
      response: idorDossierRes,
      inertia,
    })
    assert.equal(idorDossierRes.statusCode, 403)

    const missingDossierRes = makeMockResponse()
    await ownerCtrl.dossier({
      auth: {},
      params: { id: '99999999-9999-4999-8999-999999999999' },
      request: { accepts: () => 'json' },
      response: missingDossierRes,
      inertia,
    })
    assert.equal(missingDossierRes.statusCode, 404)
  })
})

describe('K10 Route, Boundary, and D07/Wording Guards', () => {
  it('registers authenticated /audits and /findings/:id/dispositions routes with zero playwright* imports or legal-finality claims', () => {
    const routesSource = readFileSync(path.join(webRoot, 'start', 'routes.ts'), 'utf8')
    assert.match(routesSource, /router\.get\('\/audits',\s*\[AuditsController,\s*'hub'\]\)/)
    assert.match(routesSource, /router\.get\('\/audits\/targets\/:id',\s*\[AuditsController,\s*'queue'\]\)/)
    assert.match(routesSource, /router\.get\('\/audits\/scans\/:id',\s*\[AuditsController,\s*'dossier'\]\)/)
    assert.match(
      routesSource,
      /router\.get\('\/findings\/:id\/dispositions',\s*\[DispositionsController,\s*'index'\]\)/
    )
    assert.match(
      routesSource,
      /router\.post\('\/findings\/:id\/dispositions',\s*\[DispositionsController,\s*'store'\]\)/
    )

    const auditsControllerSrc = readFileSync(
      path.join(webRoot, 'app', 'controllers', 'audits_controller.ts'),
      'utf8'
    )
    const dispositionsControllerSrc = readFileSync(
      path.join(webRoot, 'app', 'dispositions', 'controllers', 'dispositions_controller.ts'),
      'utf8'
    )
    assert.doesNotMatch(auditsControllerSrc, /playwright/i)
    assert.doesNotMatch(dispositionsControllerSrc, /playwright/i)

    const homeSrc = readFileSync(path.join(webRoot, 'inertia', 'pages', 'home.tsx'), 'utf8')
    assert.match(homeSrc, /href="\/audits"/)
    assert.match(homeSrc, /vibe-cod|Lovable|Bolt\.new|Cursor/i)

    const inertiaFiles = collectSourceFiles(path.join(webRoot, 'inertia'))
    const bannedWording = /\b(illegal|unlawful|non[- ]?compliant|compliant|certified)\b/i
    const playwrightImportPattern =
      /from\s+['"]@?playwright|require\(\s*['"]@?playwright|import\(\s*['"]@?playwright/
    for (const file of inertiaFiles) {
      const src = readFileSync(file, 'utf8')
      assert.doesNotMatch(src, playwrightImportPattern, `Forbidden playwright import in ${file}`)
      assert.doesNotMatch(src, bannedWording, `Banned legal-finality wording in ${file}`)
    }
  })

  it('registers GET /login and GET /register and AuthPagesController renders auth/access or redirects signed-in users', async () => {
    const routesSrc = readFileSync(path.join(webRoot, 'start', 'routes.ts'), 'utf8')
    assert.match(routesSrc, /router\.get\('\/login',\s*\[AuthPagesController,\s*'login'\]\)/)
    assert.match(routesSrc, /router\.get\('\/register',\s*\[AuthPagesController,\s*'register'\]\)/)

    const { default: AuthPagesController } = await import(
      '../build/app/controllers/auth_pages_controller.js'
    )
    const controller = new AuthPagesController()

    const rendered = []
    const redirected = []
    const guestCtx = {
      auth: { check: async () => false },
      inertia: {
        render: (page, props) => {
          rendered.push({ page, props })
          return { page, props }
        },
      },
      response: {
        redirect: (url) => {
          redirected.push(url)
          return url
        },
      },
    }

    await controller.login(guestCtx)
    await controller.register(guestCtx)
    assert.deepEqual(rendered, [
      { page: 'auth/access', props: { initialMode: 'login' } },
      { page: 'auth/access', props: { initialMode: 'register' } },
    ])

    const authedCtx = {
      ...guestCtx,
      auth: { check: async () => true },
    }
    await controller.login(authedCtx)
    await controller.register(authedCtx)
    assert.deepEqual(redirected, ['/audits', '/audits'])
  })

  it('prevents TuyauProvider client crash, validates demo-vibe-saas target URL, and skips repo analysis on failed evidence', async () => {
    const inertiaFiles = collectSourceFiles(path.join(webRoot, 'inertia'))
    for (const file of inertiaFiles) {
      const src = readFileSync(file, 'utf8')
      assert.doesNotMatch(
        src,
        /from\s+['"]@adonisjs\/inertia\/react['"]/,
        `Use @inertiajs/react Link instead of @adonisjs/inertia/react in ${file}`
      )
    }

    const { createTargetValidator } = await import(
      '../build/app/targets/validators/target_validator.js'
    )
    const validated = await createTargetValidator.validate({
      url: 'http://demo-vibe-saas:4173',
      kind: 'synthetic_showcase',
      demoSlug: 'vibe-saas-broken',
    })
    assert.equal(validated.url, 'http://demo-vibe-saas:4173')
    assert.equal(validated.kind, 'synthetic_showcase')

    const { buildDefaultAuditProcessor } = await import(
      '../build/app/scans/services/default_audit_processor.js'
    )
    const { InMemoryArtifactStore } = await import(
      '../build/app/scans/storage/artifact_store.js'
    )
    const { FindingPersistenceService, InMemoryFindingPersistenceRepository } = await import(
      '../build/app/scans/services/finding_persistence_service.js'
    )

    let repoAnalyzerCalled = false
    const processor = buildDefaultAuditProcessor(
      new InMemoryArtifactStore(),
      new FindingPersistenceService(new InMemoryFindingPersistenceRepository()),
      {
        nodeEnv: 'development',
        redactionServerKey: TEST_HMAC_KEY,
        repoPath: '/tmp/sandbox-repo',
        collectUrlFn: async () => ({
          status: 'error',
          targetUrl: 'http://demo-vibe-saas:4173',
          finalUrl: 'http://demo-vibe-saas:4173',
          collectedAt: new Date().toISOString(),
          httpStatus: null,
          responseHeaders: {},
          requests: [],
          cookies: [],
          localStorage: {},
          sessionStorage: {},
          scripts: [],
          sourceMaps: [],
          visibleText: '',
          html: '',
          axeViolations: [],
          errorMessage: 'Navigation timeout',
        }),
        safeFetchFn: async () => ({ status: 404, headers: {}, body: '' }),
        analyzeRepositoryFn: async () => {
          repoAnalyzerCalled = true
          return { findings: [], detectedPlatforms: [], filesScanned: 0 }
        },
      }
    )

    const result = await processor({
      jobId: 'job-err-1',
      workspaceId: 'ws-err-1',
      scanExecutionId: 'scan-err-1',
      payload: {
        targetId: 'target-err-1',
        targetUrl: 'http://demo-vibe-saas:4173',
        jurisdiction: 'AU',
        repositoryRef: { owner: 'sandbox', repo: 'vibe-saas-broken', defaultBranch: 'main' },
      },
    })
    assert.equal(repoAnalyzerCalled, false, 'Repo analyzer must be skipped when collector fails')
    assert.equal(result.summaryExtra?.repoFindingsCount, 0)
  })
})
