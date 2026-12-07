import type {
  DowngradedAnalysisPermissions,
  GitHubPermissionMap,
  PrWriteTokenPermissions,
} from './github_token_policy.js'

export interface VerifiedOAuthIdentity {
  login: string
  userId: string
  scopes: string[]
}

export interface VerifiedAppInstallation {
  installationId: string
  accountLogin: string
  repositorySelection: 'selected' | 'all'
  grantedPermissions: GitHubPermissionMap
}

export interface GitHubProviderRepo {
  id: string
  owner: string
  name: string
  fullName: string
  defaultBranch: string
  isPrivate: boolean
  isSandbox: boolean
  providerKind: 'local_sandbox' | 'github'
}

export type OperatorRepoPermissionLevel = 'admin' | 'maintain' | 'write' | 'read' | 'none'

export interface OperatorRepoPermissionResult {
  allowed: boolean
  permission: OperatorRepoPermissionLevel
}

export interface MintedInstallationToken {
  token: string
  permissions: DowngradedAnalysisPermissions
  repositories: string[]
  expiresAt: string
}

export interface MintedPrWriteToken {
  token: string
  permissions: PrWriteTokenPermissions
  repositories: string[]
  expiresAt: string
}

export interface GitHubProviderAdapter {
  verifyOAuthToken(input: { accessToken: string }): Promise<VerifiedOAuthIdentity>
  verifyAppInstallation(input: {
    installationId: string
    repositorySelection: 'selected' | 'only_selected' | 'all'
  }): Promise<VerifiedAppInstallation>
  listInstallationRepos(input: {
    installationId: string
    accessToken: string
  }): Promise<GitHubProviderRepo[]>
  checkUserRepoPermission(input: {
    accessToken: string
    operatorLogin: string
    owner: string
    repo: string
  }): Promise<OperatorRepoPermissionResult>
  mintScopedInstallationToken(input: {
    installationId: string
    repositories: string[]
    permissions?: GitHubPermissionMap
  }): Promise<MintedInstallationToken>
  mintScopedPrWriteToken(input: {
    installationId: string
    repositories: string[]
    permissions?: GitHubPermissionMap
  }): Promise<MintedPrWriteToken>
}
