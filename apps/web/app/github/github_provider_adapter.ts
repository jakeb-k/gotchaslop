import { randomBytes } from 'node:crypto'
import type {
  GitHubProviderAdapter,
  GitHubProviderRepo,
  MintedInstallationToken,
  MintedPrWriteToken,
  OperatorRepoPermissionLevel,
  OperatorRepoPermissionResult,
  VerifiedAppInstallation,
  VerifiedOAuthIdentity,
} from './github_provider_types.js'
import {
  assertNoWorkflowsWritePermission,
  buildAnalysisTokenPermissions,
  buildPrWriteTokenPermissions,
  type DowngradedAnalysisPermissions,
  type GitHubPermissionMap,
  type PrWriteTokenPermissions,
} from './github_token_policy.js'

export type {
  GitHubProviderAdapter,
  GitHubProviderRepo,
  MintedInstallationToken,
  MintedPrWriteToken,
  OperatorRepoPermissionLevel,
  OperatorRepoPermissionResult,
  VerifiedAppInstallation,
  VerifiedOAuthIdentity,
}

export interface SandboxAdapterSeed {
  oauthTokens?: Record<string, VerifiedOAuthIdentity>
  installations?: Record<string, VerifiedAppInstallation>
  installationRepos?: Record<string, GitHubProviderRepo[]>
  repoPermissions?: Record<string, OperatorRepoPermissionLevel>
}

const DEFAULT_SANDBOX_REPO: GitHubProviderRepo = {
  id: 'sandbox-vibe-saas-broken',
  owner: 'local-git',
  name: 'vibe-saas-broken',
  fullName: 'local-git/vibe-saas-broken',
  defaultBranch: 'main',
  isPrivate: true,
  isSandbox: true,
  providerKind: 'local_sandbox',
}

const WRITE_CAPABLE_ROLES = new Set<OperatorRepoPermissionLevel>(['admin', 'maintain', 'write'])

/**
 * Deterministic in-memory / local-sandbox GitHub provider adapter for G0-G3
 * verification and K08 tests.
 */
export class SandboxGitHubProviderAdapter implements GitHubProviderAdapter {
  private readonly oauthTokens: Map<string, VerifiedOAuthIdentity>
  private readonly installations: Map<string, VerifiedAppInstallation>
  private readonly installationRepos: Map<string, GitHubProviderRepo[]>
  private readonly repoPermissions: Map<string, OperatorRepoPermissionLevel>
  readonly mintedRequests: Array<{
    installationId: string
    repositories: string[]
    permissions: DowngradedAnalysisPermissions
  }> = []
  readonly mintedPrWriteRequests: Array<{
    installationId: string
    repositories: string[]
    permissions: PrWriteTokenPermissions
  }> = []

  constructor(seed: SandboxAdapterSeed = {}) {
    this.oauthTokens = new Map(Object.entries(seed.oauthTokens ?? {}))
    this.installations = new Map(Object.entries(seed.installations ?? {}))
    this.installationRepos = new Map(Object.entries(seed.installationRepos ?? {}))
    this.repoPermissions = new Map(Object.entries(seed.repoPermissions ?? {}))
  }

  async verifyOAuthToken(input: { accessToken: string }): Promise<VerifiedOAuthIdentity> {
    const token = input.accessToken.trim()
    const seeded = this.oauthTokens.get(token)
    if (seeded) return seeded
    if (token.startsWith('gho_sandbox_') || token.startsWith('sandbox-oauth-')) {
      return {
        login: 'sandbox-operator',
        userId: '1001',
        scopes: ['read:user', 'user:email'],
      }
    }
    throw new Error('invalid_github_oauth_token')
  }

  async verifyAppInstallation(input: {
    installationId: string
    repositorySelection: 'selected' | 'only_selected' | 'all'
  }): Promise<VerifiedAppInstallation> {
    const seeded = this.installations.get(input.installationId)
    if (seeded) {
      assertNoWorkflowsWritePermission(seeded.grantedPermissions)
      return seeded
    }
    return {
      installationId: input.installationId,
      accountLogin: 'sandbox-operator',
      repositorySelection: input.repositorySelection === 'all' ? 'all' : 'selected',
      grantedPermissions: {
        contents: 'write',
        pull_requests: 'write',
        metadata: 'read',
      },
    }
  }

  async listInstallationRepos(input: {
    installationId: string
    accessToken: string
  }): Promise<GitHubProviderRepo[]> {
    if (!input.accessToken.trim()) {
      throw new Error('github_installation_repos_failed')
    }
    return this.installationRepos.get(input.installationId) ?? [DEFAULT_SANDBOX_REPO]
  }

  async checkUserRepoPermission(input: {
    operatorLogin: string
    owner: string
    repo: string
  }): Promise<OperatorRepoPermissionResult> {
    const key = `${input.operatorLogin}:${input.owner}/${input.repo}`
    const permission = this.repoPermissions.get(key) ?? 'admin'
    return {
      allowed: WRITE_CAPABLE_ROLES.has(permission),
      permission,
    }
  }

  async mintScopedInstallationToken(input: {
    installationId: string
    repositories: string[]
    permissions?: GitHubPermissionMap
  }): Promise<MintedInstallationToken> {
    const downgraded = buildAnalysisTokenPermissions(input.permissions)
    this.mintedRequests.push({
      installationId: input.installationId,
      repositories: [...input.repositories],
      permissions: downgraded,
    })
    return {
      token: `ghs_sandbox_readonly_${randomBytes(12).toString('hex')}`,
      permissions: downgraded,
      repositories: [...input.repositories],
      expiresAt: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
    }
  }

  async mintScopedPrWriteToken(input: {
    installationId: string
    repositories: string[]
    permissions?: GitHubPermissionMap
  }): Promise<MintedPrWriteToken> {
    const prPerms = buildPrWriteTokenPermissions(input.permissions)
    this.mintedPrWriteRequests.push({
      installationId: input.installationId,
      repositories: [...input.repositories],
      permissions: prPerms,
    })
    return {
      token: `ghs_sandbox_pr_write_${randomBytes(12).toString('hex')}`,
      permissions: prPerms,
      repositories: [...input.repositories],
      expiresAt: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
    }
  }
}

export {
  GitHubRestProviderAdapter,
  type GitHubRestAdapterConfig,
} from './github_rest_provider_adapter.js'
