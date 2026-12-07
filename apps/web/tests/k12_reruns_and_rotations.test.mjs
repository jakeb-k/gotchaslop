import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import path from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { computeSecretFingerprint } from '@gotchaslop/audit-engine/redactor'
import { InMemoryAuditsHubRepository } from '../build/app/audits/repositories/audits_hub_repository.js'
import { AuditsHubService } from '../build/app/audits/services/audits_hub_service.js'
import AuditsController from '../build/app/controllers/audits_controller.js'
import RotationAttestationsController from '../build/app/remediations/controllers/rotation_attestations_controller.js'
import { InMemoryRerunDiffRepository } from '../build/app/remediations/repositories/rerun_diff_repository.js'
import { InMemoryRotationAttestationRepository } from '../build/app/remediations/repositories/rotation_attestation_repository.js'
import { RerunDiffService } from '../build/app/remediations/services/rerun_diff_service.js'
import { RotationAttestationService } from '../build/app/remediations/services/rotation_attestation_service.js'
import { createRotationAttestationValidator } from '../build/app/remediations/validators/rotation_attestation_validator.js'
import {
  InMemoryScanDispatchRepository,
  ScanDispatchService,
} from '../build/app/scans/services/scan_dispatch_service.js'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)
const WEB_ROOT = path.resolve(__dirname, '..')

const WS_OWNER = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const WS_OTHER = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
const TARGET_ID = '11111111-1111-4111-8111-111111111111'
const MISSING_TARGET_ID = '99999999-9999-4999-8999-999999999999'
const PRED_SCAN_ID = '22222222-2222-4222-8222-222222222222'
const CURR_SCAN_ID = '33333333-3333-4333-8333-333333333333'
const TEST_HMAC_KEY = 'k12-web-rotations-and-diff-hmac-key'
const RAW_STRIPE = ['sk', 'live', 'k12_test_secret_value_123456'].join('_')
const SECRET_FP_HEX = computeSecretFingerprint(RAW_STRIPE, TARGET_ID, TEST_HMAC_KEY)

function makeMockResponse() {
  return {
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
}

function collectSourceFiles(dir) {
  const out = []
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry)
    if (statSync(full).isDirectory()) out.push(...collectSourceFiles(full))
    else if (/\.(ts|tsx|js|mjs)$/.test(entry)) out.push(full)
  }
  return out
}

describe('K12 RotationAttestationService & RotationAttestationsController (C05, C09)', () => {
  it('enforces workspace IDOR 403, 404, 422 validation, secret redaction in providerNote, and upsert persistence', async () => {
    const repo = new InMemoryRotationAttestationRepository()
    repo.targets.set(TARGET_ID, { id: TARGET_ID, workspaceId: WS_OWNER })

    const service = new RotationAttestationService(repo, { redactionServerKey: TEST_HMAC_KEY })
    const ownerCtrl = new RotationAttestationsController(service, async () => ({
      user: { id: 10 },
      workspace: { id: WS_OWNER },
    }))
    const otherCtrl = new RotationAttestationsController(service, async () => ({
      user: { id: 20 },
      workspace: { id: WS_OTHER },
    }))

    // 400 malformed UUID
    const badRes = makeMockResponse()
    await ownerCtrl.index({ auth: {}, params: { id: 'bad-id' }, response: badRes })
    assert.equal(badRes.statusCode, 400)
    assert.deepEqual(badRes.body, { error: 'invalid_target_id' })

    // 422 VineJS validator rejects non-hex fingerprint & empty/oversized providerNote
    await assert.rejects(() =>
      createRotationAttestationValidator.validate({
        secretFingerprintHmac: 'not-a-hex-string!',
        providerNote: 'Rotated in Stripe',
      })
    )
    await assert.rejects(() =>
      createRotationAttestationValidator.validate({
        secretFingerprintHmac: SECRET_FP_HEX,
        providerNote: '   ',
      })
    )
    await assert.rejects(() =>
      createRotationAttestationValidator.validate({
        secretFingerprintHmac: SECRET_FP_HEX,
        providerNote: 'a'.repeat(501),
      })
    )

    // 403 cross-workspace IDOR on POST & GET
    const idorPost = makeMockResponse()
    await otherCtrl.store({
      auth: {},
      params: { id: TARGET_ID },
      request: {
        validateUsing: (v) =>
          v.validate({ secretFingerprintHmac: SECRET_FP_HEX, providerNote: 'IDOR attempt' }),
      },
      response: idorPost,
    })
    assert.equal(idorPost.statusCode, 403)
    assert.deepEqual(idorPost.body, { error: 'forbidden_workspace' })

    const idorGet = makeMockResponse()
    await otherCtrl.index({ auth: {}, params: { id: TARGET_ID }, response: idorGet })
    assert.equal(idorGet.statusCode, 403)

    // 404 missing target
    const notFoundRes = makeMockResponse()
    await ownerCtrl.index({ auth: {}, params: { id: MISSING_TARGET_ID }, response: notFoundRes })
    assert.equal(notFoundRes.statusCode, 404)
    assert.deepEqual(notFoundRes.body, { error: 'target_not_found' })

    // 201 valid attestation with raw secret scrubbed from providerNote
    const createRes = makeMockResponse()
    await ownerCtrl.store({
      auth: {},
      params: { id: TARGET_ID },
      request: {
        validateUsing: (v) =>
          v.validate({
            secretFingerprintHmac: SECRET_FP_HEX.toUpperCase(),
            providerNote: `  Rotated ${RAW_STRIPE} in Stripe Dashboard  `,
          }),
      },
      response: createRes,
    })
    assert.equal(createRes.statusCode, 201)
    assert.equal(createRes.body.attestation.secretFingerprintHmac, SECRET_FP_HEX)
    assert.equal(createRes.body.attestation.attestedByUserId, 10)
    assert.equal(createRes.body.attestation.providerNote.includes(RAW_STRIPE), false)
    assert.match(createRes.body.attestation.providerNote, /\[REDACTED\]/)

    // 200 list returns persisted attestation
    const listRes = makeMockResponse()
    await ownerCtrl.index({ auth: {}, params: { id: TARGET_ID }, response: listRes })
    assert.equal(listRes.statusCode, 200)
    assert.equal(listRes.body.attestations.length, 1)
  })
})

describe('K12 RerunDiffService, Dossier Projections & ScanDispatchService (C09, K10, K12)', () => {
  it('computes rerun diff, enforces IDOR, marks regression_detected, and projects rerunDiff + plan details into DossierPageProps', async () => {
    const diffRepo = new InMemoryRerunDiffRepository()
    diffRepo.scans.set(PRED_SCAN_ID, {
      id: PRED_SCAN_ID,
      workspaceId: WS_OWNER,
      targetId: TARGET_ID,
      predecessorExecutionId: null,
      status: 'completed',
      jurisdiction: 'AU',
      completedAt: '2026-12-07T00:00:00.000Z',
      createdAt: '2026-12-07T00:00:00.000Z',
    })
    diffRepo.scans.set(CURR_SCAN_ID, {
      id: CURR_SCAN_ID,
      workspaceId: WS_OWNER,
      targetId: TARGET_ID,
      predecessorExecutionId: PRED_SCAN_ID,
      status: 'completed',
      jurisdiction: 'AU',
      completedAt: '2026-12-07T01:00:00.000Z',
      createdAt: '2026-12-07T01:00:00.000Z',
    })
    diffRepo.findings.push(
      {
        id: 'f-prev-env',
        workspaceId: WS_OWNER,
        scanExecutionId: PRED_SCAN_ID,
        ruleId: 'repo-tracked-env-secrets',
        ruleVersion: '1.0.0',
        classification: 'observed_fact',
        severity: 'critical',
        title: 'Tracked .env secrets',
        summary: 'Secret in .env',
        redactedEvidence: {
          findingKey: 'repo-tracked-env-secrets:abc',
          location: '.env',
          secretFingerprints: [SECRET_FP_HEX],
        },
        secretFingerprintHmac: SECRET_FP_HEX,
        createdAt: '2026-12-07T00:00:00.000Z',
      },
      {
        id: 'f-prev-fonts',
        workspaceId: WS_OWNER,
        scanExecutionId: PRED_SCAN_ID,
        ruleId: 'repo-dynamic-google-fonts',
        ruleVersion: '1.0.0',
        classification: 'observed_fact',
        severity: 'medium',
        title: 'Dynamic Google Fonts',
        summary: 'External font link',
        redactedEvidence: {
          findingKey: 'repo-dynamic-google-fonts:def',
          location: 'index.html',
        },
        secretFingerprintHmac: null,
        createdAt: '2026-12-07T00:00:00.000Z',
      },
      {
        id: 'f-curr-regressed',
        workspaceId: WS_OWNER,
        scanExecutionId: CURR_SCAN_ID,
        ruleId: 'repo-unsafe-x-frame-options-deny',
        ruleVersion: '1.0.0',
        classification: 'observed_fact',
        severity: 'medium',
        title: `X-Frame-Options: DENY with ${RAW_STRIPE}`,
        summary: 'Unsafe header introduced by bad Fix PR',
        redactedEvidence: {
          findingKey: 'repo-unsafe-x-frame-options-deny:ghi',
          location: 'vercel.json',
        },
        secretFingerprintHmac: null,
        createdAt: '2026-12-07T01:00:00.000Z',
      }
    )
    diffRepo.remediationPlans.push({
      id: 'plan-k12-1',
      workspaceId: WS_OWNER,
      scanExecutionId: PRED_SCAN_ID,
      findingId: 'f-prev-fonts',
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'low_deterministic',
      status: 'pr_opened',
      prUrl: 'https://github.com/local-git/vibe-saas-broken/pull/5',
      prNumber: 5,
      branchName: 'gotchaslop/fix-fonts',
      builderPrompt: 'Self-host fonts',
      proposedTests: [],
      createdAt: '2026-12-07T00:10:00.000Z',
      updatedAt: null,
    })

    const diffService = new RerunDiffService(diffRepo, { redactionServerKey: TEST_HMAC_KEY })
    const hubRepo = new InMemoryAuditsHubRepository()
    hubRepo.workspaces.set(WS_OWNER, { id: WS_OWNER, name: 'Owner', slug: 'owner' })
    hubRepo.targets.set(TARGET_ID, {
      id: TARGET_ID,
      workspaceId: WS_OWNER,
      url: 'http://demo-vibe-saas:4173',
      kind: 'synthetic_showcase',
      verificationStatus: 'pre_authorized',
      demoSlug: 'vibe-saas-broken',
      createdAt: '2026-12-07T00:00:00.000Z',
    })
    for (const s of diffRepo.scans.values()) {
      hubRepo.scans.set(s.id, { ...s, summary: { composedProfiles: ['AU'] } })
    }
    hubRepo.findings.push(...diffRepo.findings)
    hubRepo.remediationPlans.push({
      id: 'plan-curr-1',
      workspaceId: WS_OWNER,
      scanExecutionId: CURR_SCAN_ID,
      findingId: 'f-curr-regressed',
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'low_deterministic',
      status: 'pr_opened',
      prUrl: 'https://github.com/local-git/vibe-saas-broken/pull/9',
      prNumber: 9,
      branchName: 'gotchaslop/fix-headers',
      builderPrompt: `Remove DENY without leaking ${RAW_STRIPE}`,
      proposedTests: [
        {
          path: 'tests/gotchaslop-security-headers.test.mjs',
          runner: 'node_test',
          description: 'Checks headers',
          content: 'assert.ok(true)',
        },
      ],
      createdAt: '2026-12-07T01:05:00.000Z',
    })

    const hubService = new AuditsHubService(hubRepo, { redactionServerKey: TEST_HMAC_KEY })
    const ownerAuditsCtrl = new AuditsController(hubService, async () => ({ id: WS_OWNER }), diffService)
    const otherAuditsCtrl = new AuditsController(hubService, async () => ({ id: WS_OTHER }), diffService)

    // Controller diff endpoint: 400, 403 IDOR, 404, and 200
    const badRes = makeMockResponse()
    await ownerAuditsCtrl.diff({ auth: {}, params: { id: 'bad' }, response: badRes })
    assert.equal(badRes.statusCode, 400)

    const idorRes = makeMockResponse()
    await otherAuditsCtrl.diff({ auth: {}, params: { id: CURR_SCAN_ID }, response: idorRes })
    assert.equal(idorRes.statusCode, 403)

    const missingRes = makeMockResponse()
    await ownerAuditsCtrl.diff({
      auth: {},
      params: { id: '99999999-9999-4999-8999-999999999999' },
      response: missingRes,
    })
    assert.equal(missingRes.statusCode, 404)

    const okDiffRes = makeMockResponse()
    await ownerAuditsCtrl.diff({ auth: {}, params: { id: CURR_SCAN_ID }, response: okDiffRes })
    assert.equal(okDiffRes.statusCode, 200)
    assert.equal(okDiffRes.body.diff.resolvedCount, 1) // fonts resolved
    assert.equal(okDiffRes.body.diff.rotationRequiredCount, 1) // .env unattested
    assert.equal(okDiffRes.body.diff.regressedCount, 1) // new X-Frame-Options: DENY
    assert.equal(okDiffRes.body.markedRegressionPlansCount, 1)
    assert.equal(diffRepo.remediationPlans[0]?.status, 'regression_detected')
    assert.equal(JSON.stringify(okDiffRes.body).includes(RAW_STRIPE), false)

    // After attestation, .env moves from rotationRequired to resolved
    diffRepo.attestations.push({
      workspaceId: WS_OWNER,
      targetId: TARGET_ID,
      secretFingerprintHmac: SECRET_FP_HEX,
    })
    const afterAttestOutcome = await diffService.getScanDiff({
      workspaceId: WS_OWNER,
      scanExecutionId: CURR_SCAN_ID,
    })
    assert.equal(afterAttestOutcome.ok, true)
    if (afterAttestOutcome.ok && afterAttestOutcome.diff) {
      assert.equal(afterAttestOutcome.diff.rotationRequiredCount, 0)
      assert.equal(afterAttestOutcome.diff.resolvedCount, 2)
    }

    // AuditsHubService.getScanDossierData projects rerunDiff & full remediationPlan details safely
    const dossier = await hubService.getScanDossierData({
      workspaceId: WS_OWNER,
      scanExecutionId: CURR_SCAN_ID,
    })
    assert.equal(dossier.ok, true)
    if (dossier.ok) {
      assert.equal(dossier.data.scan.predecessorExecutionId, PRED_SCAN_ID)
      assert.ok(dossier.data.rerunDiff)
      assert.equal(dossier.data.rerunDiff.regressedCount, 1)
      const findingDto = dossier.data.buckets.observed_facts[0]
      assert.ok(findingDto?.remediationPlan)
      assert.equal(findingDto.remediationPlan.status, 'regression_detected')
      assert.equal(findingDto.remediationPlan.prNumber, 9)
      assert.equal(findingDto.remediationPlan.branchName, 'gotchaslop/fix-headers')
      assert.equal(findingDto.remediationPlan.proposedTests.length, 1)
      assert.equal(findingDto.remediationPlan.builderPrompt.includes(RAW_STRIPE), false)
      assert.equal(JSON.stringify(dossier.data).includes(RAW_STRIPE), false)
    }

    // ScanDispatchService links predecessorExecutionId on subsequent scans
    const dispatchRepo = new InMemoryScanDispatchRepository()
    const dispatchedPayloads = []
    const dispatcher = new ScanDispatchService(
      {
        authorize: async () => ({
          allowed: true,
          target: { id: TARGET_ID, url: 'http://demo-vibe-saas:4173' },
        }),
      },
      dispatchRepo,
      {
        enqueue: async (payload) => {
          dispatchedPayloads.push(payload)
          return { jobId: `job-${dispatchedPayloads.length}` }
        },
      }
    )
    const firstDispatch = await dispatcher.dispatchScan({
      workspaceId: WS_OWNER,
      targetId: TARGET_ID,
    })
    const secondDispatch = await dispatcher.dispatchScan({
      workspaceId: WS_OWNER,
      targetId: TARGET_ID,
    })
    assert.equal(firstDispatch.ok && secondDispatch.ok, true)
    assert.equal(dispatchedPayloads[0]?.predecessorExecutionId, null)
    assert.equal(dispatchedPayloads[1]?.predecessorExecutionId, firstDispatch.ok ? firstDispatch.scanExecutionId : '')
  })

  it('gates diff on terminal scan status, preserves pendingKeyRotationsCount from rerunDiff, and enforces cross-workspace/cross-target predecessor isolation', async () => {
    const OTHER_TARGET_ID = '44444444-4444-4444-8444-444444444444'
    const QUEUED_SCAN_ID = '55555555-5555-4555-8555-555555555555'
    const FAILED_SCAN_ID = '66666666-6666-4666-8666-666666666666'
    const CROSS_WS_PRED_ID = '77777777-7777-4777-8777-777777777777'
    const CROSS_WS_CURR_ID = '88888888-8888-4888-8888-888888888888'
    const CROSS_TGT_PRED_ID = '12121212-1212-4121-8121-121212121212'
    const CROSS_TGT_CURR_ID = '13131313-1313-4131-8131-131313131313'

    const diffRepo = new InMemoryRerunDiffRepository()
    const hubRepo = new InMemoryAuditsHubRepository()
    hubRepo.workspaces.set(WS_OWNER, { id: WS_OWNER, name: 'Owner', slug: 'owner' })
    hubRepo.targets.set(TARGET_ID, {
      id: TARGET_ID,
      workspaceId: WS_OWNER,
      url: 'http://demo-vibe-saas:4173',
      kind: 'synthetic_showcase',
      verificationStatus: 'pre_authorized',
      demoSlug: 'vibe-saas-broken',
      createdAt: '2026-12-07T00:00:00.000Z',
    })

    const scans = [
      {
        id: PRED_SCAN_ID,
        workspaceId: WS_OWNER,
        targetId: TARGET_ID,
        predecessorExecutionId: null,
        status: 'completed',
        jurisdiction: 'AU',
        completedAt: '2026-12-07T00:00:00.000Z',
        createdAt: '2026-12-07T00:00:00.000Z',
      },
      {
        id: CURR_SCAN_ID,
        workspaceId: WS_OWNER,
        targetId: TARGET_ID,
        predecessorExecutionId: PRED_SCAN_ID,
        status: 'completed',
        jurisdiction: 'AU',
        completedAt: '2026-12-07T01:00:00.000Z',
        createdAt: '2026-12-07T01:00:00.000Z',
      },
      {
        id: QUEUED_SCAN_ID,
        workspaceId: WS_OWNER,
        targetId: TARGET_ID,
        predecessorExecutionId: PRED_SCAN_ID,
        status: 'queued',
        jurisdiction: 'AU',
        completedAt: null,
        createdAt: '2026-12-07T02:00:00.000Z',
      },
      {
        id: FAILED_SCAN_ID,
        workspaceId: WS_OWNER,
        targetId: TARGET_ID,
        predecessorExecutionId: PRED_SCAN_ID,
        status: 'failed',
        jurisdiction: 'AU',
        completedAt: null,
        createdAt: '2026-12-07T03:00:00.000Z',
      },
      {
        id: CROSS_WS_PRED_ID,
        workspaceId: WS_OTHER,
        targetId: TARGET_ID,
        predecessorExecutionId: null,
        status: 'completed',
        jurisdiction: 'AU',
        completedAt: '2026-12-07T00:00:00.000Z',
        createdAt: '2026-12-07T00:00:00.000Z',
      },
      {
        id: CROSS_WS_CURR_ID,
        workspaceId: WS_OWNER,
        targetId: TARGET_ID,
        predecessorExecutionId: CROSS_WS_PRED_ID,
        status: 'completed',
        jurisdiction: 'AU',
        completedAt: '2026-12-07T01:00:00.000Z',
        createdAt: '2026-12-07T01:00:00.000Z',
      },
      {
        id: CROSS_TGT_PRED_ID,
        workspaceId: WS_OWNER,
        targetId: OTHER_TARGET_ID,
        predecessorExecutionId: null,
        status: 'completed',
        jurisdiction: 'AU',
        completedAt: '2026-12-07T00:00:00.000Z',
        createdAt: '2026-12-07T00:00:00.000Z',
      },
      {
        id: CROSS_TGT_CURR_ID,
        workspaceId: WS_OWNER,
        targetId: TARGET_ID,
        predecessorExecutionId: CROSS_TGT_PRED_ID,
        status: 'completed',
        jurisdiction: 'AU',
        completedAt: '2026-12-07T01:00:00.000Z',
        createdAt: '2026-12-07T01:00:00.000Z',
      },
    ]

    for (const s of scans) {
      diffRepo.scans.set(s.id, s)
      hubRepo.scans.set(s.id, { ...s, summary: { composedProfiles: ['AU'] } })
    }

    const secretFinding = {
      id: 'f-prev-secret-only',
      workspaceId: WS_OWNER,
      scanExecutionId: PRED_SCAN_ID,
      ruleId: 'repo-tracked-env-secrets',
      ruleVersion: '1.0.0',
      classification: 'observed_fact',
      severity: 'critical',
      title: 'Tracked .env secrets',
      summary: 'Secret in .env',
      redactedEvidence: {
        findingKey: 'repo-tracked-env-secrets:only',
        location: '.env',
        secretFingerprints: [SECRET_FP_HEX],
      },
      secretFingerprintHmac: SECRET_FP_HEX,
      createdAt: '2026-12-07T00:00:00.000Z',
    }
    diffRepo.findings.push(secretFinding)
    hubRepo.findings.push(secretFinding)

    const diffService = new RerunDiffService(diffRepo, { redactionServerKey: TEST_HMAC_KEY })
    const hubService = new AuditsHubService(hubRepo, { redactionServerKey: TEST_HMAC_KEY })

    // (a) Non-terminal queued & failed scans return diff: null in both getScanDiff and getScanDossierData
    for (const scanId of [QUEUED_SCAN_ID, FAILED_SCAN_ID]) {
      const diffOutcome = await diffService.getScanDiff({
        workspaceId: WS_OWNER,
        scanExecutionId: scanId,
      })
      assert.deepEqual(diffOutcome, { ok: true, diff: null, markedRegressionPlansCount: 0 })

      const dossierOutcome = await hubService.getScanDossierData({
        workspaceId: WS_OWNER,
        scanExecutionId: scanId,
      })
      assert.equal(dossierOutcome.ok, true)
      if (dossierOutcome.ok) {
        assert.equal(dossierOutcome.data.rerunDiff, null)
      }
    }

    // (b) DossierPageProps.pendingKeyRotationsCount >= 1 when unattested secret is absent from current scan
    //     but present in rerunDiff.rotationRequired
    const dossierBeforeAttest = await hubService.getScanDossierData({
      workspaceId: WS_OWNER,
      scanExecutionId: CURR_SCAN_ID,
    })
    assert.equal(dossierBeforeAttest.ok, true)
    if (dossierBeforeAttest.ok) {
      assert.ok(dossierBeforeAttest.data.rerunDiff)
      assert.equal(dossierBeforeAttest.data.rerunDiff.rotationRequiredCount, 1)
      assert.equal(dossierBeforeAttest.data.pendingKeyRotationsCount, 1)
    }

    // Once attested, pendingKeyRotationsCount drops to 0
    hubRepo.attestations.push({
      id: 'att-1',
      workspaceId: WS_OWNER,
      targetId: TARGET_ID,
      secretFingerprintHmac: SECRET_FP_HEX,
      attestedByUserId: 10,
      attestedAt: '2026-12-07T01:30:00.000Z',
    })
    const dossierAfterAttest = await hubService.getScanDossierData({
      workspaceId: WS_OWNER,
      scanExecutionId: CURR_SCAN_ID,
    })
    assert.equal(dossierAfterAttest.ok, true)
    if (dossierAfterAttest.ok) {
      assert.equal(dossierAfterAttest.data.rerunDiff?.rotationRequiredCount, 0)
      assert.equal(dossierAfterAttest.data.pendingKeyRotationsCount, 0)
    }

    // (c) Cross-workspace and cross-target predecessorExecutionId isolation
    for (const scanId of [CROSS_WS_CURR_ID, CROSS_TGT_CURR_ID]) {
      const diffOutcome = await diffService.getScanDiff({
        workspaceId: WS_OWNER,
        scanExecutionId: scanId,
      })
      assert.deepEqual(diffOutcome, { ok: true, diff: null, markedRegressionPlansCount: 0 })

      const dossierOutcome = await hubService.getScanDossierData({
        workspaceId: WS_OWNER,
        scanExecutionId: scanId,
      })
      assert.equal(dossierOutcome.ok, true)
      if (dossierOutcome.ok) {
        assert.equal(dossierOutcome.data.rerunDiff, null)
      }
    }
  })
})

describe('K12 Routes, K01 Zero-Playwright, Zero @adonisjs/inertia/react, and D07 Wording Guards', () => {
  it('verifies new routes and enforces K01, TuyauProvider avoidance, and zero banned legal-finality wording', () => {
    const routesSrc = readFileSync(path.join(WEB_ROOT, 'start', 'routes.ts'), 'utf8')
    assert.match(routesSrc, /router\.get\('\/audits\/scans\/:id\/diff',\s*\[AuditsController,\s*'diff'\]\)/)
    assert.match(
      routesSrc,
      /router\.get\('\/targets\/:id\/rotations',\s*\[RotationAttestationsController,\s*'index'\]\)/
    )
    assert.match(
      routesSrc,
      /router\.post\('\/targets\/:id\/rotations',\s*\[RotationAttestationsController,\s*'store'\]\)/
    )

    const remediationFiles = collectSourceFiles(path.join(WEB_ROOT, 'app', 'remediations'))
    for (const file of remediationFiles) {
      const src = readFileSync(file, 'utf8')
      assert.doesNotMatch(src, /playwright/i, `Forbidden playwright reference in ${file}`)
    }

    const inertiaFiles = collectSourceFiles(path.join(WEB_ROOT, 'inertia'))
    const bannedWording = /\b(illegal|unlawful|non[- ]?compliant|compliant|certified)\b/i
    const playwrightImportPattern =
      /from\s+['"]@?playwright|require\(\s*['"]@?playwright|import\(\s*['"]@?playwright/
    for (const file of inertiaFiles) {
      const src = readFileSync(file, 'utf8')
      assert.doesNotMatch(src, playwrightImportPattern, `Forbidden playwright import in ${file}`)
      assert.doesNotMatch(
        src,
        /from\s+['"]@adonisjs\/inertia\/react['"]/,
        `Forbidden @adonisjs/inertia/react import in ${file}`
      )
      assert.doesNotMatch(src, bannedWording, `Banned legal-finality wording in ${file}`)
    }
  })
})
