import { createSign } from 'node:crypto'
import {
  assertSafeGitHubApiBaseUrl,
  assertSafeGitHubPathSegment,
} from '@gotchaslop/audit-engine/remediation'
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
  type GitHubPermissionMap,
} from './github_token_policy.js'

export interface GitHubRestAdapterConfig {
  appId: string
  appPrivateKeyPem: string
  apiBaseUrl?: string
  timeoutMs?: number
  allowInsecureLocalhostForTests?: boolean
}

const DEFAULT_TIMEOUT_MS = 10_000
const WRITE_CAPABLE_ROLES = new Set<OperatorRepoPermissionLevel>(['admin', 'maintain', 'write'])

/**
 * Production GitHub REST API v3 adapter enforcing downgraded read-only
 * analysis tokens and zero `workflows: write` / `workflows: admin`.
 */
export class GitHubRestProviderAdapter implements GitHubProviderAdapter {
  private readonly apiBaseUrl: string
  private readonly timeoutMs: number

  constructor(private readonly config: GitHubRestAdapterConfig) {
    this.apiBaseUrl = assertSafeGitHubApiBaseUrl(config.apiBaseUrl ?? 'https://api.github.com', {
      allowInsecureLocalhostForTests: config.allowInsecureLocalhostForTests,
    })
    this.timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS
  }

  private buildAppJwt(): string {
    const now = Math.floor(Date.now() / 1000)
    const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url')
    const payload = Buffer.from(
      JSON.stringify({ iat: now - 30, exp: now + 540, iss: this.config.appId })
    ).toString('base64url')
    const signer = createSign('RSA-SHA256')
    signer.update(`${header}.${payload}`)
    signer.end()
    const sig = signer.sign(this.config.appPrivateKeyPem, 'base64url')
    return `${header}.${payload}.${sig}`
  }

  async verifyOAuthToken(input: { accessToken: string }): Promise<VerifiedOAuthIdentity> {
    const res = await fetch(`${this.apiBaseUrl}/user`, {
      redirect: 'error',
      headers: {
        Authorization: `Bearer ${input.accessToken}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
      },
      signal: AbortSignal.timeout(this.timeoutMs),
    })
    if (!res.ok) {
      await res.body?.cancel()
      throw new Error('invalid_github_oauth_token')
    }
    const data = (await res.json()) as { login: string; id: number }
    const scopesHeader = res.headers.get('x-oauth-scopes') ?? ''
    return {
      login: data.login,
      userId: String(data.id),
      scopes: scopesHeader
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
    }
  }

  async verifyAppInstallation(input: { installationId: string }): Promise<VerifiedAppInstallation> {
    const installationId = encodeURIComponent(
      assertSafeGitHubPathSegment(input.installationId, 'installationId')
    )
    const res = await fetch(`${this.apiBaseUrl}/app/installations/${installationId}`, {
      redirect: 'error',
      headers: {
        Authorization: `Bearer ${this.buildAppJwt()}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
      },
      signal: AbortSignal.timeout(this.timeoutMs),
    })
    if (!res.ok) {
      await res.body?.cancel()
      throw new Error('github_app_installation_not_found')
    }
    const data = (await res.json()) as {
      id: number
      account: { login: string }
      repository_selection: 'selected' | 'all'
      permissions: GitHubPermissionMap
    }
    assertNoWorkflowsWritePermission(data.permissions ?? {})
    return {
      installationId: String(data.id),
      accountLogin: data.account.login,
      repositorySelection: data.repository_selection,
      grantedPermissions: data.permissions ?? {},
    }
  }

  async listInstallationRepos(input: {
    installationId: string
    accessToken: string
  }): Promise<GitHubProviderRepo[]> {
    const installationId = encodeURIComponent(
      assertSafeGitHubPathSegment(input.installationId, 'installationId')
    )
    const res = await fetch(
      `${this.apiBaseUrl}/user/installations/${installationId}/repositories`,
      {
        redirect: 'error',
        headers: {
          Authorization: `Bearer ${input.accessToken}`,
          Accept: 'application/vnd.github+json',
          'X-GitHub-Api-Version': '2022-11-28',
        },
        signal: AbortSignal.timeout(this.timeoutMs),
      }
    )
    if (!res.ok) {
      await res.body?.cancel()
      throw new Error('github_installation_repos_failed')
    }
    const data = (await res.json()) as {
      repositories: Array<{
        id: number
        name: string
        full_name: string
        default_branch: string
        private: boolean
        owner: { login: string }
      }>
    }
    return data.repositories.map((repo) => ({
      id: String(repo.id),
      owner: repo.owner.login,
      name: repo.name,
      fullName: repo.full_name,
      defaultBranch: repo.default_branch,
      isPrivate: repo.private,
      isSandbox: false,
      providerKind: 'github',
    }))
  }

  async checkUserRepoPermission(input: {
    accessToken: string
    operatorLogin: string
    owner: string
    repo: string
  }): Promise<OperatorRepoPermissionResult> {
    const owner = encodeURIComponent(assertSafeGitHubPathSegment(input.owner, 'owner'))
    const repo = encodeURIComponent(assertSafeGitHubPathSegment(input.repo, 'repo'))
    const operatorLogin = encodeURIComponent(
      assertSafeGitHubPathSegment(input.operatorLogin, 'operatorLogin')
    )
    const url = `${this.apiBaseUrl}/repos/${owner}/${repo}/collaborators/${operatorLogin}/permission`
    const res = await fetch(url, {
      redirect: 'error',
      headers: {
        Authorization: `Bearer ${input.accessToken}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
      },
      signal: AbortSignal.timeout(this.timeoutMs),
    })
    if (!res.ok) {
      await res.body?.cancel()
      return { allowed: false, permission: 'none' }
    }
    const data = (await res.json()) as { permission?: OperatorRepoPermissionLevel }
    const permission = data.permission ?? 'none'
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
    const body = {
      ...(input.repositories.length > 0 ? { repositories: input.repositories } : {}),
      permissions: downgraded,
    }
    const installationId = encodeURIComponent(
      assertSafeGitHubPathSegment(input.installationId, 'installationId')
    )
    const res = await fetch(
      `${this.apiBaseUrl}/app/installations/${installationId}/access_tokens`,
      {
        method: 'POST',
        redirect: 'error',
        headers: {
          Authorization: `Bearer ${this.buildAppJwt()}`,
          Accept: 'application/vnd.github+json',
          'Content-Type': 'application/json',
          'X-GitHub-Api-Version': '2022-11-28',
        },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(this.timeoutMs),
      }
    )
    if (!res.ok) {
      await res.body?.cancel()
      throw new Error('github_mint_token_failed')
    }
    const data = (await res.json()) as { token: string; expires_at: string }
    return {
      token: data.token,
      permissions: downgraded,
      repositories: [...input.repositories],
      expiresAt: data.expires_at,
    }
  }

  async mintScopedPrWriteToken(input: {
    installationId: string
    repositories: string[]
    permissions?: GitHubPermissionMap
  }): Promise<MintedPrWriteToken> {
    const prPerms = buildPrWriteTokenPermissions(input.permissions)
    const body = {
      ...(input.repositories.length > 0 ? { repositories: input.repositories } : {}),
      permissions: prPerms,
    }
    const installationId = encodeURIComponent(
      assertSafeGitHubPathSegment(input.installationId, 'installationId')
    )
    const res = await fetch(
      `${this.apiBaseUrl}/app/installations/${installationId}/access_tokens`,
      {
        method: 'POST',
        redirect: 'error',
        headers: {
          Authorization: `Bearer ${this.buildAppJwt()}`,
          Accept: 'application/vnd.github+json',
          'Content-Type': 'application/json',
          'X-GitHub-Api-Version': '2022-11-28',
        },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(this.timeoutMs),
      }
    )
    if (!res.ok) {
      await res.body?.cancel()
      throw new Error('github_mint_pr_token_failed')
    }
    const data = (await res.json()) as { token: string; expires_at: string }
    return {
      token: data.token,
      permissions: prPerms,
      repositories: [...input.repositories],
      expiresAt: data.expires_at,
    }
  }
}
