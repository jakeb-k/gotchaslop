import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import path from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { InMemoryFixPrWriter } from '@gotchaslop/audit-engine/remediation'
import { summarizeFixPrs } from '../build/app/audits/services/audits_hub_helpers.js'
import {
  GitHubRestProviderAdapter,
  SandboxGitHubProviderAdapter,
} from '../build/app/github/github_provider_adapter.js'
import {
  buildPrWriteTokenPermissions,
  ForbiddenGitHubPermissionError,
  PR_WRITE_TOKEN_PERMISSIONS,
} from '../build/app/github/github_token_policy.js'
import RemediationsController from '../build/app/remediations/controllers/remediations_controller.js'
import { parseRepoBindingToken } from '../build/app/remediations/repositories/lucid_remediation_repository.js'
import { InMemoryRemediationRepository } from '../build/app/remediations/repositories/remediation_repository.js'
import { RemediationService } from '../build/app/remediations/services/remediation_service.js'
import { remediationPlanValidator } from '../build/app/remediations/validators/remediation_validator.js'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)
const WEB_ROOT = path.resolve(__dirname, '..')

const WORKSPACE_OWNER = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const WORKSPACE_OTHER = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
const FINDING_ENV_ID = '11111111-1111-4111-8111-111111111111'
const FINDING_RLS_ID = '22222222-2222-4222-8222-222222222222'
const FINDING_UNLINKED_ID = '33333333-3333-4333-8333-333333333333'
const FINDING_EXTERNAL_ID = '44444444-4444-4444-8444-444444444444'
const FINDING_NO_CI_ID = '77777777-7777-4777-8777-777777777777'
const FINDING_NON_ACTIONABLE_ID = '88888888-8888-4888-8888-888888888888'
const MISSING_FINDING_ID = '99999999-9999-4999-8999-999999999999'

const TEST_HMAC_KEY = 'k09-web-remediations-hmac-test-key-32b'
const DYNAMIC_STRIPE_KEY = ['sk', 'live', 'k09_web_secret_987654'].join('_')

function seedFindingContext(overrides = {}) {
  return {
    id: FINDING_ENV_ID,
    workspaceId: WORKSPACE_OWNER,
    scanExecutionId: '55555555-5555-4555-8555-555555555555',
    targetId: '66666666-6666-4666-8666-666666666666',
    targetUrl: 'http://demo-vibe-saas:4173',
    targetKind: 'synthetic_showcase',
    workspaceExternalOnboardingEnabled: false,
    ruleId: 'repo-tracked-env-secrets',
    ruleVersion: '1.0.0',
    classification: 'observed_fact',
    severity: 'critical',
    title: 'Tracked .env file contains secrets',
    summary: `Found ${DYNAMIC_STRIPE_KEY} in .env`,
    redactedEvidence: {
      evidenceSnippet: 'STRIPE_KEY=[REDACTED]',
      location: '.env',
      confidenceLevel: 'high_deterministic_ast',
      regressionRiskTier: 'low_deterministic',
      rule: {
        id: 'repo-tracked-env-secrets',
        version: '1.0.0',
        sourceCitation: 'OWASP Secrets Management',
        sourceEffectiveDate: '2026-01-01',
        jurisdiction: 'AU',
        exclusions: [],
        evidenceBoundary: 'Static check',
      },
      secretFingerprints: ['hmac_fp_env_1'],
    },
    secretFingerprintHmac: 'hmac_fp_env_1',
    linkedRepo: {
      owner: 'local-git',
      name: 'vibe-saas-broken',
      fullName: 'local-git/vibe-saas-broken',
      defaultBranch: 'main',
      installationId: 'inst-sandbox-1',
      isSandbox: true,
      providerKind: 'local_sandbox',
    },
    ...overrides,
  }
}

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

function collectFiles(dir) {
  const out = []
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry)
    if (statSync(full).isDirectory()) out.push(...collectFiles(full))
    else if (/\.(ts|js|mjs)$/.test(entry)) out.push(full)
  }
  return out
}

describe('K09 PR-Write Token Policy & Provider Adapter (C07, C08)', () => {
  it('mints scoped PR-write token (contents: write, pull_requests: write) and rejects workflows: write', async () => {
    assert.deepEqual(buildPrWriteTokenPermissions(), PR_WRITE_TOKEN_PERMISSIONS)
    assert.throws(
      () => buildPrWriteTokenPermissions({ contents: 'write', pull_requests: 'write', workflows: 'write' }),
      (err) =>
        err instanceof ForbiddenGitHubPermissionError &&
        err.code === 'forbidden_workflows_write_permission'
    )
    assert.throws(
      () => buildPrWriteTokenPermissions({ contents: 'admin' }),
      (err) =>
        err instanceof ForbiddenGitHubPermissionError &&
        err.code === 'forbidden_pr_write_permission'
    )

    const sandboxProvider = new SandboxGitHubProviderAdapter()
    const minted = await sandboxProvider.mintScopedPrWriteToken({
      installationId: 'inst-1',
      repositories: ['vibe-saas-broken'],
      permissions: PR_WRITE_TOKEN_PERMISSIONS,
    })
    assert.deepEqual(minted.permissions, {
      contents: 'write',
      pull_requests: 'write',
      metadata: 'read',
    })
    assert.equal('workflows' in minted.permissions, false)

    const restAdapter = new GitHubRestProviderAdapter({
      appId: '123',
      appPrivateKeyPem: 'unused-in-policy-check',
    })
    await assert.rejects(
      () =>
        restAdapter.mintScopedPrWriteToken({
          installationId: 'inst-1',
          repositories: ['app'],
          permissions: { contents: 'write', pull_requests: 'write', workflows: 'write' },
        }),
      (err) =>
        err instanceof ForbiddenGitHubPermissionError &&
        err.code === 'forbidden_workflows_write_permission'
    )
  })
})

describe('K09 RemediationService Orchestration (C07, C08, C09)', () => {
  it('plans without minting write tokens, mints ONLY on PR creation, and opens Draft vs non-Draft PRs', async () => {
    const repo = new InMemoryRemediationRepository()
    repo.findings.set(FINDING_ENV_ID, seedFindingContext())
    repo.findings.set(FINDING_NO_CI_ID, seedFindingContext({ id: FINDING_NO_CI_ID }))
    repo.findings.set(
      FINDING_RLS_ID,
      seedFindingContext({
        id: FINDING_RLS_ID,
        ruleId: 'repo-supabase-rls-missing',
        title: 'Missing RLS on public.invoices',
        summary: 'Table public.invoices has no ENABLE ROW LEVEL SECURITY.',
        redactedEvidence: {
          evidenceSnippet: 'CREATE TABLE public.invoices (id uuid)',
          location: 'supabase/migrations/001.sql#public.invoices',
          confidenceLevel: 'high_deterministic_ast',
          regressionRiskTier: 'high_draft_manual',
        },
        secretFingerprintHmac: null,
      })
    )

    const provider = new SandboxGitHubProviderAdapter()
    const prWriter = new InMemoryFixPrWriter()
    const service = new RemediationService(repo, {
      githubProvider: provider,
      prWriter,
      redactionServerKey: TEST_HMAC_KEY,
    })

    // 1. Plan does NOT mint PR-write tokens
    const planned = await service.planForFinding({
      workspaceId: WORKSPACE_OWNER,
      findingId: FINDING_ENV_ID,
      hasCiWorkflows: true,
    })
    assert.equal(planned.ok, true)
    if (!planned.ok) return
    assert.equal(planned.remediationPlan.status, 'planned')
    assert.equal(planned.remediationPlan.prUrl, null)
    assert.equal(planned.remediationPlan.prNumber, null)
    assert.equal(planned.remediationPlan.branchName, null)
    assert.equal(planned.remediationPlan.proposedTests.length > 0, true)
    assert.equal(provider.mintedPrWriteRequests.length, 0)

    // 2. List does NOT mint PR-write tokens
    const listed = await service.listForFinding({
      workspaceId: WORKSPACE_OWNER,
      findingId: FINDING_ENV_ID,
    })
    assert.equal(listed.ok, true)
    if (listed.ok) assert.equal(listed.remediations.length, 1)
    assert.equal(provider.mintedPrWriteRequests.length, 0)

    // 3. Create PR for low-risk .env fix WITH CI -> opens non-Draft PR and mints 1 scoped PR-write token
    const prOutcome = await service.createPrForFinding({
      workspaceId: WORKSPACE_OWNER,
      findingId: FINDING_ENV_ID,
      hasCiWorkflows: true,
    })
    assert.equal(prOutcome.ok, true)
    if (!prOutcome.ok) return
    assert.equal(prOutcome.remediationPlan.status, 'pr_opened')
    assert.equal(prOutcome.pr.isDraft, false)
    assert.equal(prOutcome.remediationPlan.prNumber, 1)
    assert.ok(prOutcome.remediationPlan.branchName?.startsWith('gotchaslop/fix-'))
    assert.equal(provider.mintedPrWriteRequests.length, 1)
    assert.deepEqual(provider.mintedPrWriteRequests[0]?.permissions, PR_WRITE_TOKEN_PERMISSIONS)

    // 4. Create PR for high-risk Supabase RLS WITH CI -> opens Draft PR ('draft_pr_opened')
    const rlsOutcome = await service.createPrForFinding({
      workspaceId: WORKSPACE_OWNER,
      findingId: FINDING_RLS_ID,
      hasCiWorkflows: true,
    })
    assert.equal(rlsOutcome.ok, true)
    if (!rlsOutcome.ok) return
    assert.equal(rlsOutcome.remediationPlan.status, 'draft_pr_opened')
    assert.equal(rlsOutcome.pr.isDraft, true)

    // 5. Create PR for low-risk .env fix WITHOUT CI -> opens Draft PR ('draft_pr_opened')
    const noCiOutcome = await service.createPrForFinding({
      workspaceId: WORKSPACE_OWNER,
      findingId: FINDING_NO_CI_ID,
      hasCiWorkflows: false,
    })
    assert.equal(noCiOutcome.ok, true)
    if (!noCiOutcome.ok) return
    assert.equal(noCiOutcome.remediationPlan.status, 'draft_pr_opened')
    assert.equal(noCiOutcome.pr.isDraft, true)

    // 6. Idempotent double-click on FINDING_ENV_ID returns existing open PR without minting a second token
    const tokenCountBeforeDoubleClick = provider.mintedPrWriteRequests.length
    const prCountBeforeDoubleClick = prWriter.createdPrs.length
    const idempotentOutcome = await service.createPrForFinding({
      workspaceId: WORKSPACE_OWNER,
      findingId: FINDING_ENV_ID,
      hasCiWorkflows: true,
    })
    assert.equal(idempotentOutcome.ok, true)
    if (!idempotentOutcome.ok) return
    assert.equal(idempotentOutcome.idempotent, true)
    assert.equal(idempotentOutcome.remediationPlan.id, prOutcome.remediationPlan.id)
    assert.equal(provider.mintedPrWriteRequests.length, tokenCountBeforeDoubleClick)
    assert.equal(prWriter.createdPrs.length, prCountBeforeDoubleClick)

    // Verify summarizeFixPrs handles 'planned' and 'draft_pr_opened'
    const summary = summarizeFixPrs(repo.plans)
    assert.equal(summary.readyCount, 1)
    assert.equal(summary.prOpenedCount, 1)
    assert.equal(summary.draftCount, 2)
  })

  it('enforces workspace IDOR isolation, sandbox-only repo guard, unlinked guard, and failure recording', async () => {
    const repo = new InMemoryRemediationRepository()
    repo.findings.set(FINDING_ENV_ID, seedFindingContext())
    repo.findings.set(
      FINDING_UNLINKED_ID,
      seedFindingContext({ id: FINDING_UNLINKED_ID, linkedRepo: null })
    )
    repo.findings.set(
      FINDING_EXTERNAL_ID,
      seedFindingContext({
        id: FINDING_EXTERNAL_ID,
        targetKind: 'external_url',
        workspaceExternalOnboardingEnabled: false,
        linkedRepo: {
          owner: 'acme',
          name: 'customer-app',
          fullName: 'acme/customer-app',
          defaultBranch: 'main',
          installationId: 'inst-ext-1',
          isSandbox: false,
          providerKind: 'github',
        },
      })
    )

    const provider = new SandboxGitHubProviderAdapter()
    const failingWriter = {
      async createFixPr() {
        throw new Error('simulated_github_outage')
      },
    }
    const service = new RemediationService(repo, {
      githubProvider: provider,
      prWriter: failingWriter,
      redactionServerKey: TEST_HMAC_KEY,
      externalGitHubOnboardingEnabled: false,
    })

    // Cross-workspace IDOR rejected across plan, list, createPr
    const idorPlan = await service.planForFinding({
      workspaceId: WORKSPACE_OTHER,
      findingId: FINDING_ENV_ID,
    })
    assert.deepEqual(idorPlan, { ok: false, status: 403, error: 'forbidden_workspace' })

    const idorList = await service.listForFinding({
      workspaceId: WORKSPACE_OTHER,
      findingId: FINDING_ENV_ID,
    })
    assert.deepEqual(idorList, { ok: false, status: 403, error: 'forbidden_workspace' })

    const idorPr = await service.createPrForFinding({
      workspaceId: WORKSPACE_OTHER,
      findingId: FINDING_ENV_ID,
    })
    assert.deepEqual(idorPr, { ok: false, status: 403, error: 'forbidden_workspace' })

    // Missing finding -> 404
    const notFound = await service.planForFinding({
      workspaceId: WORKSPACE_OWNER,
      findingId: MISSING_FINDING_ID,
    })
    assert.deepEqual(notFound, { ok: false, status: 404, error: 'finding_not_found' })

    // Unlinked repo -> 422 without minting token
    const unlinked = await service.createPrForFinding({
      workspaceId: WORKSPACE_OWNER,
      findingId: FINDING_UNLINKED_ID,
    })
    assert.deepEqual(unlinked, { ok: false, status: 422, error: 'repository_not_linked' })

    // External repo blocked by sandbox-only guard -> 403 without minting token
    const blockedExt = await service.createPrForFinding({
      workspaceId: WORKSPACE_OWNER,
      findingId: FINDING_EXTERNAL_ID,
    })
    assert.deepEqual(blockedExt, {
      ok: false,
      status: 403,
      error: 'external_github_onboarding_disabled',
    })
    assert.equal(provider.mintedPrWriteRequests.length, 0)

    // Writer failure persists status: 'failed' cleanly
    const failedOutcome = await service.createPrForFinding({
      workspaceId: WORKSPACE_OWNER,
      findingId: FINDING_ENV_ID,
      hasCiWorkflows: true,
    })
    assert.equal(failedOutcome.ok, false)
    assert.equal(failedOutcome.status, 502)
    assert.equal(failedOutcome.error, 'github_pr_creation_failed')
    if (!failedOutcome.ok) {
      assert.equal(failedOutcome.remediationPlan?.status, 'failed')
    }
  })
})

describe('K09 RemediationsController, Validator, Routes & Boundary Guards', () => {
  it('validates RemediationsController endpoints, VineJS validator, routes, and zero-playwright boundary', async () => {
    const repo = new InMemoryRemediationRepository()
    repo.findings.set(FINDING_ENV_ID, seedFindingContext())

    const provider = new SandboxGitHubProviderAdapter()
    const prWriter = new InMemoryFixPrWriter()
    const service = new RemediationService(repo, {
      githubProvider: provider,
      prWriter,
      redactionServerKey: TEST_HMAC_KEY,
    })
    const ownerController = new RemediationsController(service, async () => ({
      user: { id: 1 },
      workspace: { id: WORKSPACE_OWNER },
    }))
    const otherController = new RemediationsController(service, async () => ({
      user: { id: 2 },
      workspace: { id: WORKSPACE_OTHER },
    }))

    // 400 invalid UUID
    const badRes = makeMockResponse()
    await ownerController.index({
      auth: {},
      params: { id: 'not-a-uuid' },
      response: badRes,
    })
    assert.equal(badRes.statusCode, 400)
    assert.deepEqual(badRes.body, { error: 'invalid_finding_id' })

    // 422 VineJS validator rejects invalid platform
    await assert.rejects(() =>
      remediationPlanValidator.validate({ platform: 'invalid_builder' })
    )

    // 201 POST /findings/:id/remediations/plan
    const planRes = makeMockResponse()
    await ownerController.plan({
      auth: {},
      params: { id: FINDING_ENV_ID },
      request: {
        validateUsing: (validator) => validator.validate({ platform: 'lovable', hasCiWorkflows: true }),
      },
      response: planRes,
    })
    assert.equal(planRes.statusCode, 201)
    assert.equal(planRes.body.remediationPlan.status, 'planned')
    assert.equal(provider.mintedPrWriteRequests.length, 0)

    // 201 POST /findings/:id/remediations/pr
    const prRes = makeMockResponse()
    await ownerController.createPr({
      auth: {},
      params: { id: FINDING_ENV_ID },
      request: {
        validateUsing: (validator) => validator.validate({ platform: 'lovable', hasCiWorkflows: true }),
      },
      response: prRes,
    })
    assert.equal(prRes.statusCode, 201)
    assert.equal(prRes.body.remediationPlan.status, 'pr_opened')
    assert.equal(provider.mintedPrWriteRequests.length, 1)

    // 200 GET /findings/:id/remediations
    const listRes = makeMockResponse()
    await ownerController.index({
      auth: {},
      params: { id: FINDING_ENV_ID },
      response: listRes,
    })
    assert.equal(listRes.statusCode, 200)
    assert.equal(listRes.body.remediations.length, 2)

    // 403 cross-workspace IDOR
    const idorRes = makeMockResponse()
    await otherController.createPr({
      auth: {},
      params: { id: FINDING_ENV_ID },
      request: {
        validateUsing: (validator) => validator.validate({}),
      },
      response: idorRes,
    })
    assert.equal(idorRes.statusCode, 403)
    assert.deepEqual(idorRes.body, { error: 'forbidden_workspace' })

    // Routes & K01 zero-playwright check
    const routesSrc = readFileSync(path.join(WEB_ROOT, 'start', 'routes.ts'), 'utf8')
    assert.match(routesSrc, /router\.get\('\/findings\/:id\/remediations',\s*\[RemediationsController,\s*'index'\]\)/)
    assert.match(routesSrc, /router\.post\('\/findings\/:id\/remediations\/plan',\s*\[RemediationsController,\s*'plan'\]\)/)
    assert.match(routesSrc, /\/findings\/:id\/remediations\/pr[\s\S]*scanDispatchThrottle/)

    const remediationFiles = collectFiles(path.join(WEB_ROOT, 'app', 'remediations'))
    for (const file of remediationFiles) {
      const src = readFileSync(file, 'utf8')
      assert.doesNotMatch(src, /playwright/i)
    }

    // 200 idempotent controller replay on already-opened PR
    const replayRes = makeMockResponse()
    await ownerController.createPr({
      auth: {},
      params: { id: FINDING_ENV_ID },
      request: {
        validateUsing: (validator) => validator.validate({ platform: 'lovable', hasCiWorkflows: true }),
      },
      response: replayRes,
    })
    assert.equal(replayRes.statusCode, 200)
    assert.equal(replayRes.body.idempotent, true)
    assert.equal(provider.mintedPrWriteRequests.length, 1)

    // Validator rejects traversal paths, .github/workflows, and invalid git refs
    await assert.rejects(() =>
      remediationPlanValidator.validate({
        files: [{ path: '../.env', content: 'SECRET=1' }],
      })
    )
    await assert.rejects(() =>
      remediationPlanValidator.validate({
        files: [{ path: '.github/workflows/ci.yml', content: 'name: CI' }],
      })
    )
    await assert.rejects(() =>
      remediationPlanValidator.validate({
        baseBranch: 'main..bad',
      })
    )
  })

  it('fails closed 503 github_app_not_configured without creds, checks parseRepoBindingToken targetKind, 422 non-actionable, and 403 ForbiddenGitHubPermissionError', async () => {
    const repo = new InMemoryRemediationRepository()
    repo.findings.set(
      FINDING_EXTERNAL_ID,
      seedFindingContext({
        id: FINDING_EXTERNAL_ID,
        targetKind: 'external_url',
        workspaceExternalOnboardingEnabled: true,
        linkedRepo: {
          owner: 'acme',
          name: 'customer-app',
          fullName: 'acme/customer-app',
          defaultBranch: 'main',
          installationId: 'inst-ext-99',
          isSandbox: false,
          providerKind: 'github',
        },
      })
    )
    repo.findings.set(
      FINDING_NON_ACTIONABLE_ID,
      seedFindingContext({
        id: FINDING_NON_ACTIONABLE_ID,
        ruleId: 'au-sec-client-secret-leak',
        classification: 'cannot_determine',
      })
    )

    // Fail-closed 503 when external onboarding is enabled without GITHUB_APP_ID/KEY and no injected doubles
    const prevAppId = process.env.GITHUB_APP_ID
    const prevPrivKey = process.env.GITHUB_APP_PRIVATE_KEY
    delete process.env.GITHUB_APP_ID
    delete process.env.GITHUB_APP_PRIVATE_KEY
    try {
      const unconfiguredService = new RemediationService(repo, {
        redactionServerKey: TEST_HMAC_KEY,
        externalGitHubOnboardingEnabled: true,
      })
      const unconfiguredRes = await unconfiguredService.createPrForFinding({
        workspaceId: WORKSPACE_OWNER,
        findingId: FINDING_EXTERNAL_ID,
        hasCiWorkflows: true,
      })
      assert.deepEqual(unconfiguredRes, {
        ok: false,
        status: 503,
        error: 'github_app_not_configured',
      })
    } finally {
      if (prevAppId !== undefined) process.env.GITHUB_APP_ID = prevAppId
      if (prevPrivKey !== undefined) process.env.GITHUB_APP_PRIVATE_KEY = prevPrivKey
    }

    // 422 non-actionable finding
    const sandboxService = new RemediationService(repo, {
      githubProvider: new SandboxGitHubProviderAdapter(),
      prWriter: new InMemoryFixPrWriter(),
      redactionServerKey: TEST_HMAC_KEY,
    })
    const nonActionableRes = await sandboxService.createPrForFinding({
      workspaceId: WORKSPACE_OWNER,
      findingId: FINDING_NON_ACTIONABLE_ID,
    })
    assert.deepEqual(nonActionableRes, {
      ok: false,
      status: 422,
      error: 'no_automated_patches_available',
    })

    // 403 ForbiddenGitHubPermissionError propagation
    const forbiddenProvider = {
      async mintScopedPrWriteToken() {
        throw new ForbiddenGitHubPermissionError(
          'forbidden_workflows_write_permission',
          'workflows: write denied'
        )
      },
    }
    repo.findings.set(FINDING_ENV_ID, seedFindingContext())
    const forbiddenService = new RemediationService(repo, {
      githubProvider: forbiddenProvider,
      prWriter: new InMemoryFixPrWriter(),
      redactionServerKey: TEST_HMAC_KEY,
    })
    const forbiddenRes = await forbiddenService.createPrForFinding({
      workspaceId: WORKSPACE_OWNER,
      findingId: FINDING_ENV_ID,
      hasCiWorkflows: true,
    })
    assert.deepEqual(forbiddenRes, {
      ok: false,
      status: 403,
      error: 'forbidden_workflows_write_permission',
    })

    // LucidRemediationRepository parseRepoBindingToken with targetKind
    const sandboxBinding = parseRepoBindingToken(
      'github:local-git/vibe-saas-broken@main',
      'synthetic_showcase'
    )
    assert.equal(sandboxBinding?.isSandbox, true)
    assert.equal(sandboxBinding?.providerKind, 'local_sandbox')

    // Same token on external_url MUST NOT be treated as sandbox and MUST return null without #inst=
    assert.equal(
      parseRepoBindingToken('github:local-git/vibe-saas-broken@main', 'external_url'),
      null
    )
    const extBinding = parseRepoBindingToken(
      'github:acme/customer-app@main#inst=4242',
      'external_url'
    )
    assert.equal(extBinding?.isSandbox, false)
    assert.equal(extBinding?.providerKind, 'github')
    assert.equal(extBinding?.installationId, '4242')
  })
})
