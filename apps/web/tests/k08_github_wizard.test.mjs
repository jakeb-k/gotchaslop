import assert from 'node:assert/strict'
import { createVerify, generateKeyPairSync } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  GitHubRestProviderAdapter,
  SandboxGitHubProviderAdapter,
} from '../build/app/github/github_provider_adapter.js'
import {
  ANALYSIS_TOKEN_PERMISSIONS,
  assertNoWorkflowsWritePermission,
  buildAnalysisTokenPermissions,
  evaluateGitHubRepoOnboardingPolicy,
  ForbiddenGitHubPermissionError,
} from '../build/app/github/github_token_policy.js'
import { InMemoryGitHubWizardRepository } from '../build/app/github/github_wizard_repository.js'
import { GitHubWizardService } from '../build/app/github/github_wizard_service.js'
import { installAppValidator } from '../build/app/github/validators/github_wizard_validator.js'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)
const WEB_ROOT = path.resolve(__dirname, '..')

const WORKSPACE_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const WORKSPACE_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
const TARGET_SANDBOX = '11111111-1111-4111-8111-111111111111'
const TARGET_EXTERNAL = '22222222-2222-4222-8222-222222222222'

function createSeededTargets() {
  return [
    {
      id: TARGET_SANDBOX,
      workspaceId: WORKSPACE_A,
      url: 'http://demo-vibe-saas:4173',
      kind: 'synthetic_showcase',
      verificationStatus: 'pre_authorized',
    },
    {
      id: TARGET_EXTERNAL,
      workspaceId: WORKSPACE_A,
      url: 'https://customer-app.example.com',
      kind: 'external_url',
      verificationStatus: 'unverified',
    },
  ]
}

function createMultiRepoProvider(overrides = {}) {
  return new SandboxGitHubProviderAdapter({
    oauthTokens: {
      'gho_sandbox_operator_token': {
        login: 'jakeb-k',
        userId: '42',
        scopes: ['read:user', 'user:email'],
      },
    },
    installationRepos: {
      'inst-101': [
        {
          id: 'repo-sandbox-1',
          owner: 'local-git',
          name: 'vibe-saas-broken',
          fullName: 'local-git/vibe-saas-broken',
          defaultBranch: 'main',
          isPrivate: true,
          isSandbox: true,
          providerKind: 'local_sandbox',
        },
        {
          id: 'repo-ext-1',
          owner: 'acme',
          name: 'my-vibe-saas',
          fullName: 'acme/my-vibe-saas',
          defaultBranch: 'main',
          isPrivate: true,
          isSandbox: false,
          providerKind: 'github',
        },
      ],
    },
    repoPermissions: {
      'jakeb-k:local-git/vibe-saas-broken': 'admin',
      'jakeb-k:acme/my-vibe-saas': 'write',
      ...(overrides.repoPermissions ?? {}),
    },
    installations: overrides.installations,
  })
}

describe('K08 3-Step GitHub App Wizard & Token Policy (C07 / SC-12 & SC-21)', () => {
  it('completes the 3-step OAuth + Only-Select-Repos + Repo Card link flow with downgraded read-only token', async () => {
    const repo = new InMemoryGitHubWizardRepository(createSeededTargets())
    const provider = createMultiRepoProvider()
    const service = new GitHubWizardService(repo, provider, {
      externalGitHubOnboardingEnabled: false,
    })

    const initial = await service.getWizardState(WORKSPACE_A)
    assert.equal(initial.currentStep, 1)
    assert.equal(initial.oauthConnected, false)

    // Step 1: User-to-server GitHub OAuth
    const step1 = await service.verifyUserOAuth({
      workspaceId: WORKSPACE_A,
      accessToken: 'gho_sandbox_operator_token',
    })
    assert.equal(step1.ok, true)
    assert.equal(step1.state.currentStep, 2)
    assert.equal(step1.state.operatorLogin, 'jakeb-k')

    // Rejects broad "all" repository installation
    const invalidInstall = await service.completeAppInstallation({
      workspaceId: WORKSPACE_A,
      installationId: 'inst-101',
      repositorySelection: 'all',
    })
    assert.equal(invalidInstall.ok, false)
    assert.equal(invalidInstall.error, 'only_selected_repositories_required')

    // Step 2: Only select repositories installation callback
    const step2 = await service.completeAppInstallation({
      workspaceId: WORKSPACE_A,
      installationId: 'inst-101',
      repositorySelection: 'only_selected',
    })
    assert.equal(step2.ok, true)
    assert.equal(step2.state.currentStep, 3)
    assert.equal(step2.state.repositorySelection, 'only_selected')

    // Step 3a: Visual Repo Card Picker reflects sandbox vs G3 blocked external repo
    const cards = await service.listSelectableRepos({ workspaceId: WORKSPACE_A })
    assert.equal(cards.ok, true)
    const sandboxCard = cards.repos.find((r) => r.fullName === 'local-git/vibe-saas-broken')
    const extCard = cards.repos.find((r) => r.fullName === 'acme/my-vibe-saas')
    assert.equal(sandboxCard?.selectable, true)
    assert.equal(extCard?.selectable, false)
    assert.equal(extCard?.blockedReason, 'external_github_onboarding_disabled')

    // Step 3b: Link sandbox repository with downgraded read-only analysis permissions
    const linked = await service.linkRepositoryToTarget({
      workspaceId: WORKSPACE_A,
      targetId: TARGET_SANDBOX,
      owner: 'local-git',
      repo: 'vibe-saas-broken',
    })
    assert.equal(linked.ok, true)
    assert.deepEqual(linked.analysisTokenPermissions, {
      contents: 'read',
      metadata: 'read',
    })
    assert.equal(linked.state.currentStep, 'completed')
    assert.equal(repo.verifications.length, 1)
    assert.equal(provider.mintedRequests.length, 1)
    assert.deepEqual(provider.mintedRequests[0]?.permissions, ANALYSIS_TOKEN_PERMISSIONS)
    assert.deepEqual(provider.mintedRequests[0]?.repositories, ['vibe-saas-broken'])
    assert.equal(
      JSON.stringify(linked).includes('ghs_sandbox_readonly_'),
      false,
      'Minted installation token secret must not be exposed in wizard response'
    )
  })

  it('explicitly forbids workflows: write and non-read-only analysis permissions', async () => {
    assert.throws(
      () => assertNoWorkflowsWritePermission({ contents: 'read', workflows: 'write' }),
      (err) =>
        err instanceof ForbiddenGitHubPermissionError &&
        err.code === 'forbidden_workflows_write_permission'
    )

    assert.throws(
      () => buildAnalysisTokenPermissions({ contents: 'write', metadata: 'read' }),
      (err) =>
        err instanceof ForbiddenGitHubPermissionError &&
        err.code === 'forbidden_analysis_permission'
    )

    const repo = new InMemoryGitHubWizardRepository(createSeededTargets())
    const provider = createMultiRepoProvider()
    const service = new GitHubWizardService(repo, provider, {
      externalGitHubOnboardingEnabled: false,
    })

    await service.verifyUserOAuth({
      workspaceId: WORKSPACE_A,
      accessToken: 'gho_sandbox_operator_token',
    })
    await service.completeAppInstallation({
      workspaceId: WORKSPACE_A,
      installationId: 'inst-101',
      repositorySelection: 'only_selected',
    })

    await assert.rejects(
      () =>
        service.linkRepositoryToTarget({
          workspaceId: WORKSPACE_A,
          targetId: TARGET_SANDBOX,
          owner: 'local-git',
          repo: 'vibe-saas-broken',
          requestedPermissions: { contents: 'read', metadata: 'read', workflows: 'write' },
        }),
      (err) =>
        err instanceof ForbiddenGitHubPermissionError &&
        err.code === 'forbidden_workflows_write_permission'
    )
    assert.equal(provider.mintedRequests.length, 0)
  })

  it('enforces per-run user-to-server OAuth operator permission check before linking or minting', async () => {
    const repo = new InMemoryGitHubWizardRepository(createSeededTargets())
    const provider = createMultiRepoProvider({
      repoPermissions: {
        'jakeb-k:local-git/vibe-saas-broken': 'read',
      },
    })
    const service = new GitHubWizardService(repo, provider, {
      externalGitHubOnboardingEnabled: false,
    })

    await service.verifyUserOAuth({
      workspaceId: WORKSPACE_A,
      accessToken: 'gho_sandbox_operator_token',
    })
    await service.completeAppInstallation({
      workspaceId: WORKSPACE_A,
      installationId: 'inst-101',
      repositorySelection: 'only_selected',
    })

    const denied = await service.linkRepositoryToTarget({
      workspaceId: WORKSPACE_A,
      targetId: TARGET_SANDBOX,
      owner: 'local-git',
      repo: 'vibe-saas-broken',
    })
    assert.equal(denied.ok, false)
    assert.equal(denied.status, 403)
    assert.equal(denied.error, 'operator_repo_permission_denied')
    assert.equal(provider.mintedRequests.length, 0)
  })

  it('fails closed on external non-sandbox repos until EXTERNAL_GITHUB_ONBOARDING_ENABLED is true', async () => {
    const prevEnv = process.env.EXTERNAL_GITHUB_ONBOARDING_ENABLED
    delete process.env.EXTERNAL_GITHUB_ONBOARDING_ENABLED

    try {
      const blockedDecision = evaluateGitHubRepoOnboardingPolicy({
        repo: {
          owner: 'acme',
          name: 'my-vibe-saas',
          fullName: 'acme/my-vibe-saas',
          isSandbox: false,
          providerKind: 'github',
        },
      })
      assert.deepEqual(blockedDecision, {
        allowed: false,
        reason: 'external_github_onboarding_disabled',
      })

      const repo = new InMemoryGitHubWizardRepository(createSeededTargets())
      const provider = createMultiRepoProvider()
      const gatedService = new GitHubWizardService(repo, provider)

      await gatedService.verifyUserOAuth({
        workspaceId: WORKSPACE_A,
        accessToken: 'gho_sandbox_operator_token',
      })
      await gatedService.completeAppInstallation({
        workspaceId: WORKSPACE_A,
        installationId: 'inst-101',
        repositorySelection: 'only_selected',
      })

      const blockedLink = await gatedService.linkRepositoryToTarget({
        workspaceId: WORKSPACE_A,
        targetId: TARGET_EXTERNAL,
        owner: 'acme',
        repo: 'my-vibe-saas',
      })
      assert.equal(blockedLink.ok, false)
      assert.equal(blockedLink.status, 403)
      assert.equal(blockedLink.error, 'external_github_onboarding_disabled')

      // Enable G4 ToS/DPA gate
      process.env.EXTERNAL_GITHUB_ONBOARDING_ENABLED = 'true'
      const allowedLink = await gatedService.linkRepositoryToTarget({
        workspaceId: WORKSPACE_A,
        targetId: TARGET_EXTERNAL,
        owner: 'acme',
        repo: 'my-vibe-saas',
      })
      assert.equal(allowedLink.ok, true)
      assert.deepEqual(allowedLink.analysisTokenPermissions, {
        contents: 'read',
        metadata: 'read',
      })
      const targetAfter = await repo.findTargetById(TARGET_EXTERNAL)
      assert.equal(targetAfter?.verificationStatus, 'verified')
    } finally {
      if (prevEnv === undefined) {
        delete process.env.EXTERNAL_GITHUB_ONBOARDING_ENABLED
      } else {
        process.env.EXTERNAL_GITHUB_ONBOARDING_ENABLED = prevEnv
      }
    }
  })

  it('enforces workspace isolation and K01 zero-playwright controller boundary', async () => {
    const repo = new InMemoryGitHubWizardRepository([
      ...createSeededTargets(),
      {
        id: '33333333-3333-4333-8333-333333333333',
        workspaceId: WORKSPACE_B,
        url: 'http://demo-vibe-saas:4173',
        kind: 'synthetic_showcase',
        verificationStatus: 'pre_authorized',
      },
    ])
    const provider = createMultiRepoProvider()
    const service = new GitHubWizardService(repo, provider, {
      externalGitHubOnboardingEnabled: false,
    })

    await service.verifyUserOAuth({
      workspaceId: WORKSPACE_A,
      accessToken: 'gho_sandbox_operator_token',
    })
    await service.completeAppInstallation({
      workspaceId: WORKSPACE_A,
      installationId: 'inst-101',
      repositorySelection: 'only_selected',
    })

    const crossWorkspace = await service.linkRepositoryToTarget({
      workspaceId: WORKSPACE_A,
      targetId: '33333333-3333-4333-8333-333333333333',
      owner: 'local-git',
      repo: 'vibe-saas-broken',
    })
    assert.equal(crossWorkspace.ok, false)
    assert.equal(crossWorkspace.status, 403)
    assert.equal(crossWorkspace.error, 'forbidden_workspace')

    // Verify routes and zero playwright* in apps/web/app/github
    const routesSrc = readFileSync(path.join(WEB_ROOT, 'start', 'routes.ts'), 'utf8')
    assert.ok(routesSrc.includes('/github/wizard/state'))
    assert.ok(routesSrc.includes('/github/wizard/oauth/verify'))
    assert.ok(routesSrc.includes('/github/wizard/install'))
    assert.ok(routesSrc.includes('/github/wizard/repos'))
    assert.ok(routesSrc.includes('/github/wizard/link'))

    const controllerSrc = readFileSync(
      path.join(WEB_ROOT, 'app', 'github', 'controllers', 'github_wizard_controller.ts'),
      'utf8'
    )
    assert.doesNotMatch(controllerSrc, /playwright/i)
    assert.equal(readdirSync(path.join(WEB_ROOT, 'app', 'github')).length >= 4, true)
    assert.match(routesSrc, /\/github\/wizard\/oauth\/verify[\s\S]*verificationThrottle/)
    assert.match(routesSrc, /\/github\/wizard\/install[\s\S]*verificationThrottle/)
    assert.match(routesSrc, /\/github\/wizard\/link[\s\S]*verificationThrottle/)
  })

  it('signs valid RS256 JWTs, URL-encodes path segments, uses user OAuth for installation repos, and enforces AbortSignal timeouts', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
    const adapter = new GitHubRestProviderAdapter({
      appId: '987654',
      appPrivateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
      apiBaseUrl: 'https://api.github.test',
      timeoutMs: 2500,
    })

    const calls = []
    let canceledBodies = 0
    const originalFetch = globalThis.fetch
    globalThis.fetch = async (url, init) => {
      calls.push({ url: String(url), init })
      const urlStr = String(url)
      if (urlStr.includes('/app/installations/') && !urlStr.endsWith('/access_tokens')) {
        return new Response(
          JSON.stringify({
            id: 77,
            account: { login: 'acme-org' },
            repository_selection: 'selected',
            permissions: { contents: 'write', pull_requests: 'write', metadata: 'read' },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        )
      }
      if (urlStr.includes('/user/installations/')) {
        return new Response(
          JSON.stringify({
            repositories: [
              {
                id: 101,
                name: 'app',
                full_name: 'acme/app',
                default_branch: 'main',
                private: true,
                owner: { login: 'acme' },
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        )
      }
      const failRes = new Response('not found', { status: 404 })
      const origCancel = failRes.body?.cancel.bind(failRes.body)
      if (failRes.body && origCancel) {
        failRes.body.cancel = async (...args) => {
          canceledBodies += 1
          return origCancel(...args)
        }
      }
      return failRes
    }

    try {
      await assert.rejects(
        () => adapter.verifyAppInstallation({ installationId: '../evil?x=1#frag' }),
        /Invalid GitHub path segment/i
      )
      const verified = await adapter.verifyAppInstallation({ installationId: '77' })
      assert.equal(verified.installationId, '77')
      assert.equal(calls[0].url, 'https://api.github.test/app/installations/77')
      assert.ok(calls[0].init?.signal instanceof AbortSignal)

      // Verify RS256 JWT signature using the RSA public key
      const authHeader = calls[0].init?.headers?.Authorization ?? ''
      assert.ok(authHeader.startsWith('Bearer '))
      const jwt = authHeader.slice('Bearer '.length)
      const [headerB64, payloadB64, sigB64] = jwt.split('.')
      const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'))
      const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'))
      assert.deepEqual(header, { alg: 'RS256', typ: 'JWT' })
      assert.equal(payload.iss, '987654')

      const verifier = createVerify('RSA-SHA256')
      verifier.update(`${headerB64}.${payloadB64}`)
      verifier.end()
      assert.equal(verifier.verify(publicKey, Buffer.from(sigB64, 'base64url')), true)

      // listInstallationRepos rejects traversal/slash segments and uses user OAuth token on valid IDs
      await assert.rejects(
        () =>
          adapter.listInstallationRepos({
            installationId: 'inst/99',
            accessToken: 'gho_user_token_123',
          }),
        /Invalid GitHub path segment/i
      )
      const repos = await adapter.listInstallationRepos({
        installationId: '99',
        accessToken: 'gho_user_token_123',
      })
      assert.equal(repos.length, 1)
      assert.equal(calls[1].url, 'https://api.github.test/user/installations/99/repositories')
      assert.equal(calls[1].init?.headers?.Authorization, 'Bearer gho_user_token_123')
      assert.ok(calls[1].init?.signal instanceof AbortSignal)

      // checkUserRepoPermission rejects unsafe segments and cancels body on non-OK response
      await assert.rejects(
        () =>
          adapter.checkUserRepoPermission({
            accessToken: 'gho_user_token_123',
            owner: 'org/a',
            repo: 'repo?b',
            operatorLogin: 'user#c',
          }),
        /Invalid GitHub/i
      )
      const perm = await adapter.checkUserRepoPermission({
        accessToken: 'gho_user_token_123',
        owner: 'org-a',
        repo: 'repo-b',
        operatorLogin: 'user-c',
      })
      assert.deepEqual(perm, { allowed: false, permission: 'none' })
      assert.equal(
        calls[2].url,
        'https://api.github.test/repos/org-a/repo-b/collaborators/user-c/permission'
      )
      assert.ok(calls[2].init?.signal instanceof AbortSignal)
      assert.equal(canceledBodies, 1)

      // Validator rejects path traversal / special chars in installationId
      await assert.rejects(() =>
        installAppValidator.validate({
          installationId: '../123?foo=bar#baz',
          repositorySelection: 'only_selected',
        })
      )
    } finally {
      globalThis.fetch = originalFetch
    }
  })

  it('rejects both workflows: write and workflows: admin in verifyAppInstallation and completeAppInstallation', async () => {
    for (const forbiddenLevel of ['write', 'admin']) {
      assert.throws(
        () => assertNoWorkflowsWritePermission({ contents: 'read', workflows: forbiddenLevel }),
        (err) =>
          err instanceof ForbiddenGitHubPermissionError &&
          err.code === 'forbidden_workflows_write_permission'
      )

      const provider = createMultiRepoProvider({
        installations: {
          'inst-bad': {
            installationId: 'inst-bad',
            accountLogin: 'acme',
            repositorySelection: 'selected',
            grantedPermissions: { contents: 'read', metadata: 'read', workflows: forbiddenLevel },
          },
        },
      })

      await assert.rejects(
        () =>
          provider.verifyAppInstallation({
            installationId: 'inst-bad',
            repositorySelection: 'only_selected',
          }),
        (err) =>
          err instanceof ForbiddenGitHubPermissionError &&
          err.code === 'forbidden_workflows_write_permission'
      )

      // Even if a custom provider bypasses its own check, completeAppInstallation enforces it
      const bypassingProvider = {
        verifyOAuthToken: (input) => provider.verifyOAuthToken(input),
        verifyAppInstallation: async () => ({
          installationId: 'inst-bad',
          accountLogin: 'acme',
          repositorySelection: 'selected',
          grantedPermissions: { contents: 'read', metadata: 'read', workflows: forbiddenLevel },
        }),
        listInstallationRepos: (input) => provider.listInstallationRepos(input),
        checkUserRepoPermission: (input) => provider.checkUserRepoPermission(input),
        mintScopedInstallationToken: (input) => provider.mintScopedInstallationToken(input),
      }
      const repo = new InMemoryGitHubWizardRepository(createSeededTargets())
      const service = new GitHubWizardService(repo, bypassingProvider)
      await service.verifyUserOAuth({
        workspaceId: WORKSPACE_A,
        accessToken: 'gho_sandbox_operator_token',
      })

      await assert.rejects(
        () =>
          service.completeAppInstallation({
            workspaceId: WORKSPACE_A,
            installationId: 'inst-bad',
            repositorySelection: 'only_selected',
          }),
        (err) =>
          err instanceof ForbiddenGitHubPermissionError &&
          err.code === 'forbidden_workflows_write_permission'
      )
    }
  })

  it('hides unauthorized private repos from listSelectableRepos to prevent metadata disclosure', async () => {
    const repo = new InMemoryGitHubWizardRepository(createSeededTargets())
    const provider = createMultiRepoProvider({
      repoPermissions: {
        'jakeb-k:acme/my-vibe-saas': 'none',
      },
    })
    const service = new GitHubWizardService(repo, provider, {
      externalGitHubOnboardingEnabled: true,
    })

    await service.verifyUserOAuth({
      workspaceId: WORKSPACE_A,
      accessToken: 'gho_sandbox_operator_token',
    })
    await service.completeAppInstallation({
      workspaceId: WORKSPACE_A,
      installationId: 'inst-101',
      repositorySelection: 'only_selected',
    })

    const listed = await service.listSelectableRepos({ workspaceId: WORKSPACE_A })
    assert.equal(listed.ok, true)
    assert.equal(
      listed.repos.some((r) => r.fullName === 'acme/my-vibe-saas'),
      false,
      'Unauthorized private repo metadata must not be disclosed'
    )
    assert.equal(
      listed.repos.some((r) => r.fullName === 'local-git/vibe-saas-broken'),
      true
    )
  })

  it('forbids linking a sandbox repo to an external_url target and never verifies external targets', async () => {
    const repo = new InMemoryGitHubWizardRepository(createSeededTargets())
    const provider = createMultiRepoProvider()
    const service = new GitHubWizardService(repo, provider, {
      externalGitHubOnboardingEnabled: true,
    })

    await service.verifyUserOAuth({
      workspaceId: WORKSPACE_A,
      accessToken: 'gho_sandbox_operator_token',
    })
    await service.completeAppInstallation({
      workspaceId: WORKSPACE_A,
      installationId: 'inst-101',
      repositorySelection: 'only_selected',
    })

    const blocked = await service.linkRepositoryToTarget({
      workspaceId: WORKSPACE_A,
      targetId: TARGET_EXTERNAL,
      owner: 'local-git',
      repo: 'vibe-saas-broken',
    })
    assert.equal(blocked.ok, false)
    assert.equal(blocked.status, 403)
    assert.equal(blocked.error, 'sandbox_repo_requires_showcase_target')
    assert.equal(provider.mintedRequests.length, 0)

    const targetAfter = await repo.findTargetById(TARGET_EXTERNAL)
    assert.equal(targetAfter?.verificationStatus, 'unverified')
  })
})
