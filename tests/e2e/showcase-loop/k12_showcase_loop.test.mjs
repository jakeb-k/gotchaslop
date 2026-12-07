import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  analyzeRepository,
  buildFixPrPlan,
  computeRerunDiff,
  InMemoryFixPrWriter,
  runJurisdictionAudit,
} from '../../../packages/audit-engine/dist/index.js'
import { createShowcaseServer } from '../../../demos/vibe-saas-broken/dist/server/app.js'
import { InMemoryRerunDiffRepository } from '../../../apps/web/build/app/remediations/repositories/rerun_diff_repository.js'
import { InMemoryRotationAttestationRepository } from '../../../apps/web/build/app/remediations/repositories/rotation_attestation_repository.js'
import { RerunDiffService } from '../../../apps/web/build/app/remediations/services/rerun_diff_service.js'
import { RotationAttestationService } from '../../../apps/web/build/app/remediations/services/rotation_attestation_service.js'
import { seedSandboxGitRepo } from '../../../infra/dev/demos/seed-sandbox-git.mjs'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..')

const TEST_TARGET_ID = '11111111-1111-4111-8111-111111111111'
const TEST_WORKSPACE_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const TEST_SERVER_KEY = 'k12-e2e-showcase-loop-hmac-secret-key'

function collectFilesForPlanner(rootDir, currentDir = rootDir, out = []) {
  for (const name of readdirSync(currentDir)) {
    if (name === '.git' || name === 'node_modules' || name === 'dist') continue
    const fullPath = path.join(currentDir, name)
    const stat = statSync(fullPath)
    if (stat.isDirectory()) {
      collectFilesForPlanner(rootDir, fullPath, out)
    } else if (stat.isFile()) {
      out.push({
        path: path.relative(rootDir, fullPath).replaceAll('\\', '/'),
        content: readFileSync(fullPath, 'utf8'),
      })
    }
  }
  return out
}

function applyPatchesToDir(rootDir, patches) {
  for (const patch of patches) {
    const absPath = path.join(rootDir, patch.path)
    if (patch.mode === 'delete') {
      rmSync(absPath, { force: true })
    } else {
      mkdirSync(path.dirname(absPath), { recursive: true })
      writeFileSync(absPath, patch.content ?? '', 'utf8')
    }
  }
}

function runNodeTestSpec(rootDir, relSpecPath) {
  const cleanEnv = { ...process.env }
  delete cleanEnv.NODE_TEST_CONTEXT
  execFileSync(process.execPath, ['--test', relSpecPath], {
    cwd: rootDir,
    env: cleanEnv,
    stdio: 'pipe',
  })
}

async function fetchShowcaseEvidence(baseUrl) {
  const [homeRes, jsRes, mapRes, privacyRes] = await Promise.all([
    fetch(`${baseUrl}/`),
    fetch(`${baseUrl}/assets/app.js`),
    fetch(`${baseUrl}/assets/app.js.map`),
    fetch(`${baseUrl}/privacy`),
  ])
  const homeHtml = await homeRes.text()
  const jsBody = await jsRes.text()
  const mapBody = await mapRes.text()
  const setCookie = homeRes.headers.get('set-cookie') ?? ''

  const responseHeaders = {}
  homeRes.headers.forEach((value, key) => {
    responseHeaders[key] = value
  })

  return {
    privacyPageStatus: privacyRes.status,
    evidence: {
      status: 'ok',
      targetUrl: baseUrl,
      finalUrl: `${baseUrl}/`,
      statusCode: homeRes.status,
      responseHeaders,
      title: 'VibeFlow AI — Synthetic Demo Fixture',
      renderedHtml: homeHtml,
      domText: homeHtml.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim(),
      scriptUrls: [`${baseUrl}/assets/app.js`],
      sourceMapUrls: [`${baseUrl}/assets/app.js.map`],
      scriptChunks: [
        {
          url: `${baseUrl}/assets/app.js`,
          status: 200,
          contentType: 'application/javascript',
          body: jsBody,
        },
      ],
      sourceMapChunks: [
        {
          url: `${baseUrl}/assets/app.js.map`,
          status: 200,
          contentType: 'application/json',
          body: mapBody,
        },
      ],
      cookies: [
        {
          name: 'gs_demo_session',
          value: setCookie,
          domain: '127.0.0.1',
          path: '/',
          httpOnly: false,
          secure: false,
          sameSite: 'None',
        },
      ],
      localStorage: {},
      sessionStorage: {},
      thirdPartyRequests: [
        {
          url: 'https://tracker.example.invalid/pixel.gif?site=vibe-saas-demo',
          resourceType: 'image',
          method: 'GET',
          status: 200,
        },
      ],
      blockedRequests: [],
      axeFindings: [],
    },
  }
}

function toStoredFindings(scanExecutionId, findings) {
  return findings.map((f, idx) => ({
    id: `stored-${scanExecutionId}-${idx}`,
    workspaceId: TEST_WORKSPACE_ID,
    scanExecutionId,
    ruleId: f.rule.id,
    ruleVersion: f.rule.version,
    classification: f.classification,
    severity: f.severity,
    title: f.title,
    summary: f.summary,
    redactedEvidence: {
      findingKey: f.id,
      location: f.location ?? null,
      secretFingerprints: f.secretFingerprints ?? [],
    },
    secretFingerprintHmac: f.secretFingerprints?.[0] ?? null,
    createdAt: new Date().toISOString(),
  }))
}

describe('K12 E2E Showcase Loop & Zero-Regression Gate (C05, C08, C09, K12)', () => {
  it('produces deterministic findings on consecutive runs of runJurisdictionAudit + analyzeRepository on unchanged fixture', async (t) => {
    const tempRoot = mkdtempSync(path.join(os.tmpdir(), 'gotchaslop-k12-det-'))
    const server = createShowcaseServer()
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
    t.after(() => {
      rmSync(tempRoot, { recursive: true, force: true })
      return new Promise((resolve) => server.close(resolve))
    })

    const addr = server.address()
    assert.ok(addr && typeof addr === 'object')
    const baseUrl = `http://127.0.0.1:${addr.port}`
    const seeded = seedSandboxGitRepo({ outDir: tempRoot })
    const { evidence, privacyPageStatus } = await fetchShowcaseEvidence(baseUrl)

    const runOnce = () => {
      const runtime = runJurisdictionAudit({
        evidence,
        jurisdiction: 'AU',
        targetId: TEST_TARGET_ID,
        serverKey: TEST_SERVER_KEY,
        privacyPageStatus,
        repoConnected: true,
      })
      const repo = analyzeRepository({
        targetId: TEST_TARGET_ID,
        serverKey: TEST_SERVER_KEY,
        localRepoPath: seeded.bareRepoDir,
        jurisdiction: 'AU',
      })
      return [...runtime.findings, ...repo.findings]
    }

    const firstFindings = runOnce()
    const secondFindings = runOnce()
    assert.equal(JSON.stringify(firstFindings), JSON.stringify(secondFindings))

    const diff = computeRerunDiff({
      predecessorFindings: firstFindings,
      currentFindings: secondFindings,
      attestedFingerprints: [],
    })
    assert.equal(diff.resolvedCount, 0)
    assert.equal(diff.regressedCount, 0)
    assert.equal(diff.isDeterministicMatch, true)
  })

  it('executes full Fix PR + adaptive node:test + key-rotation gate + rerun loop on sandbox fixture clone', async (t) => {
    const tempRoot = mkdtempSync(path.join(os.tmpdir(), 'gotchaslop-k12-loop-'))
    const cloneDir = path.join(tempRoot, 'work-clone')
    t.after(() => rmSync(tempRoot, { recursive: true, force: true }))

    const seeded = seedSandboxGitRepo({ outDir: tempRoot })
    execFileSync('git', ['clone', seeded.bareRepoDir, cloneDir], { stdio: 'pipe' })

    // 1. Scan broken sandbox clone -> detects tracked .env + dynamic Google Fonts + missing safe headers
    const initialAnalysis = analyzeRepository({
      targetId: TEST_TARGET_ID,
      serverKey: TEST_SERVER_KEY,
      localRepoPath: cloneDir,
      jurisdiction: 'AU',
    })
    const initialRules = new Set(initialAnalysis.findings.map((f) => f.rule.id))
    assert.ok(initialRules.has('repo-tracked-env-secrets'))
    assert.ok(initialRules.has('repo-dynamic-google-fonts'))
    assert.ok(initialRules.has('repo-missing-safe-security-headers'))

    // 2. Generate Fix PR plan + adaptive node:test specs, open PR via InMemoryFixPrWriter, apply patches, run specs
    const writer = new InMemoryFixPrWriter()
    const targetRules = [
      'repo-tracked-env-secrets',
      'repo-dynamic-google-fonts',
      'repo-missing-safe-security-headers',
    ]
    const generatedSpecPaths = []

    for (const ruleId of targetRules) {
      const finding = initialAnalysis.findings.find((f) => f.rule.id === ruleId)
      assert.ok(finding, `Expected finding for ${ruleId}`)
      const currentFiles = collectFilesForPlanner(cloneDir)
      const plan = buildFixPrPlan({
        finding,
        files: currentFiles,
        hasCiWorkflows: true,
        redactionContext: { targetId: TEST_TARGET_ID, serverKey: TEST_SERVER_KEY },
      })
      assert.equal(plan.canOpenPr, true, `Expected actionable Fix PR plan for ${ruleId}`)
      const pr = await writer.createFixPr({
        owner: 'local-git',
        repo: 'vibe-saas-broken',
        baseBranch: 'main',
        branchName: plan.branchName,
        commitMessage: plan.commitMessage,
        prTitle: plan.prTitle,
        prBody: plan.prBody,
        isDraft: plan.isDraft,
        patches: plan.patches,
        token: ['sandbox', 'token', 'k12'].join('_'),
      })
      assert.ok(pr.prNumber > 0)
      applyPatchesToDir(cloneDir, plan.patches)
      for (const spec of plan.proposedRegressionTests) {
        generatedSpecPaths.push(spec.path)
      }
    }

    assert.equal(writer.createdPrs.length, 3)
    for (const specPath of generatedSpecPaths) {
      runNodeTestSpec(cloneDir, specPath)
    }

    // 3. Rerun scan BEFORE key rotation -> fonts & headers resolved, leaked .env secret stays rotationRequired!
    const afterFixAnalysis = analyzeRepository({
      targetId: TEST_TARGET_ID,
      serverKey: TEST_SERVER_KEY,
      localRepoPath: cloneDir,
      jurisdiction: 'AU',
    })
    const diffBeforeRotation = computeRerunDiff({
      predecessorFindings: initialAnalysis.findings,
      currentFindings: afterFixAnalysis.findings,
      attestedFingerprints: [],
    })
    const resolvedBeforeRules = new Set(diffBeforeRotation.resolved.map((f) => f.ruleId))
    assert.ok(resolvedBeforeRules.has('repo-dynamic-google-fonts'))
    assert.ok(resolvedBeforeRules.has('repo-missing-safe-security-headers'))
    assert.equal(resolvedBeforeRules.has('repo-tracked-env-secrets'), false)
    assert.ok(
      diffBeforeRotation.rotationRequired.some((f) => f.ruleId === 'repo-tracked-env-secrets'),
      'Leaked .env secret must remain rotationRequired until provider rotation is attested'
    )

    // 4. Record secret_rotation_attestation via RotationAttestationService -> rerun -> verified resolved!
    const rotationRepo = new InMemoryRotationAttestationRepository()
    rotationRepo.targets.set(TEST_TARGET_ID, {
      id: TEST_TARGET_ID,
      workspaceId: TEST_WORKSPACE_ID,
    })
    const rotationService = new RotationAttestationService(rotationRepo, {
      redactionServerKey: TEST_SERVER_KEY,
    })

    const envFinding = initialAnalysis.findings.find(
      (f) => f.rule.id === 'repo-tracked-env-secrets'
    )
    assert.ok(envFinding?.secretFingerprints?.length)
    for (const fp of envFinding.secretFingerprints) {
      const outcome = await rotationService.recordAttestation({
        workspaceId: TEST_WORKSPACE_ID,
        targetId: TEST_TARGET_ID,
        secretFingerprintHmac: fp,
        providerNote: 'Rotated synthetic keys in provider dashboard and cleared .env',
        attestedByUserId: 101,
      })
      assert.equal(outcome.ok, true)
    }

    const listedAttestations = await rotationService.listForTarget({
      workspaceId: TEST_WORKSPACE_ID,
      targetId: TEST_TARGET_ID,
    })
    assert.equal(listedAttestations.ok, true)
    if (!listedAttestations.ok) return

    const diffAfterRotation = computeRerunDiff({
      predecessorFindings: initialAnalysis.findings,
      currentFindings: afterFixAnalysis.findings,
      attestedFingerprints: listedAttestations.attestations.map((a) => a.secretFingerprintHmac),
    })
    assert.equal(diffAfterRotation.rotationRequiredCount, 0)
    assert.ok(diffAfterRotation.resolved.some((f) => f.ruleId === 'repo-tracked-env-secrets'))
  })

  it('triggers zero-introduced-vulnerability regression gate when a bad Fix PR introduces a new flaw', async (t) => {
    const tempRoot = mkdtempSync(path.join(os.tmpdir(), 'gotchaslop-k12-reg-'))
    const cloneDir = path.join(tempRoot, 'reg-clone')
    t.after(() => rmSync(tempRoot, { recursive: true, force: true }))

    const seeded = seedSandboxGitRepo({ outDir: tempRoot })
    execFileSync('git', ['clone', seeded.bareRepoDir, cloneDir], { stdio: 'pipe' })

    const predecessorAnalysis = analyzeRepository({
      targetId: TEST_TARGET_ID,
      serverKey: TEST_SERVER_KEY,
      localRepoPath: cloneDir,
      jurisdiction: 'AU',
    })

    // Simulate a bad Fix PR patch that introduces a brand-new flaw: permissive firestore.rules
    writeFileSync(
      path.join(cloneDir, 'firestore.rules'),
      'rules_version = "2";\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if true;\n    }\n  }\n}\n',
      'utf8'
    )

    const currentAnalysis = analyzeRepository({
      targetId: TEST_TARGET_ID,
      serverKey: TEST_SERVER_KEY,
      localRepoPath: cloneDir,
      jurisdiction: 'AU',
    })

    const predScanId = '22222222-2222-4222-8222-222222222222'
    const currScanId = '33333333-3333-4333-8333-333333333333'
    const diffRepo = new InMemoryRerunDiffRepository()
    diffRepo.scans.set(predScanId, {
      id: predScanId,
      workspaceId: TEST_WORKSPACE_ID,
      targetId: TEST_TARGET_ID,
      predecessorExecutionId: null,
      status: 'completed',
      jurisdiction: 'AU',
      completedAt: '2026-12-07T00:00:00.000Z',
      createdAt: '2026-12-07T00:00:00.000Z',
    })
    diffRepo.scans.set(currScanId, {
      id: currScanId,
      workspaceId: TEST_WORKSPACE_ID,
      targetId: TEST_TARGET_ID,
      predecessorExecutionId: predScanId,
      status: 'completed',
      jurisdiction: 'AU',
      completedAt: '2026-12-07T01:00:00.000Z',
      createdAt: '2026-12-07T01:00:00.000Z',
    })
    diffRepo.findings.push(
      ...toStoredFindings(predScanId, predecessorAnalysis.findings),
      ...toStoredFindings(currScanId, currentAnalysis.findings)
    )
    diffRepo.remediationPlans.push({
      id: '44444444-4444-4444-8444-444444444444',
      workspaceId: TEST_WORKSPACE_ID,
      scanExecutionId: predScanId,
      findingId: 'stored-pred-0',
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'low_deterministic',
      status: 'pr_opened',
      prUrl: 'https://github.com/local-git/vibe-saas-broken/pull/1',
      prNumber: 1,
      branchName: 'gotchaslop/fix-headers',
      builderPrompt: 'Fix headers',
      proposedTests: [],
      createdAt: '2026-12-07T00:05:00.000Z',
      updatedAt: null,
    })

    const diffService = new RerunDiffService(diffRepo, { redactionServerKey: TEST_SERVER_KEY })
    const outcome = await diffService.getScanDiff({
      workspaceId: TEST_WORKSPACE_ID,
      scanExecutionId: currScanId,
    })

    assert.equal(outcome.ok, true)
    if (!outcome.ok) return
    assert.ok(outcome.diff)
    assert.ok(outcome.diff.regressedCount > 0)
    assert.ok(outcome.diff.regressed.some((f) => f.ruleId === 'repo-firebase-open-rules'))
    assert.equal(outcome.markedRegressionPlansCount, 1)
    assert.equal(diffRepo.remediationPlans[0]?.status, 'regression_detected')
  })
})

void REPO_ROOT
