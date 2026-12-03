import type { GitHubProviderAdapter, GitHubProviderRepo } from './github_provider_adapter.js'
import {
  assertNoWorkflowsWritePermission,
  buildAnalysisTokenPermissions,
  evaluateGitHubRepoOnboardingPolicy,
  isExternalGitHubOnboardingEnabled,
  type DowngradedAnalysisPermissions,
  type GitHubPermissionMap,
} from './github_token_policy.js'
import type {
  GitHubWizardRepository,
  GitHubWizardSessionState,
  LinkedRepoBinding,
} from './github_wizard_repository.js'
import {
  toPublicState,
  type GitHubWizardServiceOptions,
  type PublicWizardState,
  type RepoCardItem,
  type WizardActionResult,
} from './github_wizard_types.js'

export type { GitHubWizardServiceOptions, PublicWizardState, RepoCardItem, WizardActionResult }

/**
 * Orchestrates the 3-step click-through GitHub App onboarding wizard (C07):
 * 1. Connect GitHub OAuth (user-to-server identity + per-run permission check)
 * 2. GitHub App "Only select repositories" installation callback
 * 3. Visual Repo Card Picker + least-privilege read-only token binding
 */
export class GitHubWizardService {
  constructor(
    private readonly repository: GitHubWizardRepository,
    private readonly provider: GitHubProviderAdapter,
    private readonly options: GitHubWizardServiceOptions = {}
  ) {}

  private isExternalEnabled(): boolean {
    return this.options.externalGitHubOnboardingEnabled ?? isExternalGitHubOnboardingEnabled()
  }

  async getWizardState(workspaceId: string): Promise<PublicWizardState> {
    const state = await this.repository.getWizardState(workspaceId)
    return toPublicState(state, this.isExternalEnabled())
  }

  /**
   * Step 1: Verify user-to-server GitHub OAuth token and record operator identity.
   */
  async verifyUserOAuth(input: {
    workspaceId: string
    accessToken: string
  }): Promise<WizardActionResult<{ state: PublicWizardState }>> {
    const identity = await this.provider
      .verifyOAuthToken({ accessToken: input.accessToken })
      .catch(() => null)
    if (!identity) {
      return { ok: false, status: 403, error: 'invalid_github_oauth_token' }
    }

    const current = await this.repository.getWizardState(input.workspaceId)
    const updated: GitHubWizardSessionState = {
      ...current,
      oauthConnected: true,
      operatorLogin: identity.login,
      operatorUserId: identity.userId,
      oauthScopes: [...identity.scopes],
      oauthToken: input.accessToken,
    }
    await this.repository.saveWizardState(input.workspaceId, updated)
    return { ok: true, state: toPublicState(updated, this.isExternalEnabled()) }
  }

  /**
   * Step 2: Handle GitHub App "Only select repositories" installation callback.
   */
  async completeAppInstallation(input: {
    workspaceId: string
    installationId: string
    repositorySelection: 'selected' | 'only_selected' | 'all'
  }): Promise<WizardActionResult<{ state: PublicWizardState }>> {
    const current = await this.repository.getWizardState(input.workspaceId)
    if (!current.oauthConnected || !current.oauthToken || !current.operatorLogin) {
      return { ok: false, status: 403, error: 'github_oauth_required' }
    }
    if (input.repositorySelection === 'all') {
      return { ok: false, status: 422, error: 'only_selected_repositories_required' }
    }

    const verified = await this.provider.verifyAppInstallation({
      installationId: input.installationId,
      repositorySelection: input.repositorySelection,
    })
    assertNoWorkflowsWritePermission(verified.grantedPermissions)
    if (verified.repositorySelection === 'all') {
      return { ok: false, status: 422, error: 'only_selected_repositories_required' }
    }

    const accessibleRepos = await this.provider
      .listInstallationRepos({
        installationId: verified.installationId,
        accessToken: current.oauthToken,
      })
      .catch(() => null)
    if (!accessibleRepos || accessibleRepos.length === 0) {
      return { ok: false, status: 403, error: 'github_installation_access_denied' }
    }

    const updated: GitHubWizardSessionState = {
      ...current,
      installationId: verified.installationId,
      repositorySelection: 'only_selected',
      grantedPermissions: { ...verified.grantedPermissions },
    }
    await this.repository.saveWizardState(input.workspaceId, updated)
    return { ok: true, state: toPublicState(updated, this.isExternalEnabled()) }
  }

  /**
   * Step 3a: List visual Repo Cards annotated with per-run operator permission
   * and G3 sandbox-only onboarding eligibility. Unauthorized private repos are
   * omitted to avoid leaking private metadata.
   */
  async listSelectableRepos(input: {
    workspaceId: string
  }): Promise<WizardActionResult<{ repos: RepoCardItem[] }>> {
    const current = await this.repository.getWizardState(input.workspaceId)
    if (!current.oauthConnected || !current.oauthToken || !current.operatorLogin) {
      return { ok: false, status: 403, error: 'github_oauth_required' }
    }
    if (!current.installationId) {
      return { ok: false, status: 403, error: 'github_app_installation_required' }
    }

    const rawRepos = await this.provider.listInstallationRepos({
      installationId: current.installationId,
      accessToken: current.oauthToken,
    })
    const cards: RepoCardItem[] = []
    for (const repo of rawRepos) {
      const card = await this.buildRepoCard(repo, current)
      if (card) {
        cards.push(card)
      }
    }
    return { ok: true, repos: cards }
  }

  private async buildRepoCard(
    repo: GitHubProviderRepo,
    state: GitHubWizardSessionState
  ): Promise<RepoCardItem | null> {
    const perm = await this.provider.checkUserRepoPermission({
      accessToken: state.oauthToken ?? '',
      operatorLogin: state.operatorLogin ?? '',
      owner: repo.owner,
      repo: repo.name,
    })
    if (repo.isPrivate && !perm.allowed) {
      return null
    }

    const policy = evaluateGitHubRepoOnboardingPolicy({
      repo,
      externalGitHubOnboardingEnabled: this.isExternalEnabled(),
    })

    let blockedReason: string | null = null
    if (!policy.allowed) {
      blockedReason = policy.reason
    } else if (!perm.allowed) {
      blockedReason = 'operator_repo_permission_denied'
    }

    return {
      id: repo.id,
      owner: repo.owner,
      name: repo.name,
      fullName: repo.fullName,
      defaultBranch: repo.defaultBranch,
      isPrivate: repo.isPrivate,
      isSandbox: repo.isSandbox,
      providerKind: repo.providerKind,
      operatorPermission: perm.permission,
      selectable: blockedReason === null,
      blockedReason,
    }
  }

  /**
   * Step 3b: Verify per-run OAuth operator permission, enforce G3 sandbox policy,
   * mint a downgraded read-only analysis token (`contents: read, metadata: read`),
   * and link the repository to the workspace target.
   */
  async linkRepositoryToTarget(input: {
    workspaceId: string
    targetId: string
    owner: string
    repo: string
    requestedPermissions?: GitHubPermissionMap
  }): Promise<
    WizardActionResult<{
      binding: LinkedRepoBinding
      analysisTokenPermissions: DowngradedAnalysisPermissions
      state: PublicWizardState
    }>
  > {
    const analysisPerms = buildAnalysisTokenPermissions(input.requestedPermissions)
    const state = await this.repository.getWizardState(input.workspaceId)
    const prereqError = this.validateLinkPrerequisites(state)
    if (prereqError) return prereqError

    const target = await this.repository.findTargetById(input.targetId)
    if (!target) {
      return { ok: false, status: 404, error: 'target_not_found' }
    }
    if (target.workspaceId !== input.workspaceId) {
      return { ok: false, status: 403, error: 'forbidden_workspace' }
    }

    const candidateRepo = await this.resolveInstalledRepo(state, input.owner, input.repo)
    if (!candidateRepo) {
      return { ok: false, status: 404, error: 'repository_not_in_installation' }
    }
    if (candidateRepo.isSandbox && target.kind === 'external_url') {
      return { ok: false, status: 403, error: 'sandbox_repo_requires_showcase_target' }
    }

    return this.authorizeAndPersistBinding({
      workspaceId: input.workspaceId,
      targetId: input.targetId,
      state,
      candidateRepo,
      analysisPerms,
    })
  }

  private validateLinkPrerequisites(
    state: GitHubWizardSessionState
  ): { ok: false; status: 403; error: string } | null {
    if (!state.oauthConnected || !state.oauthToken || !state.operatorLogin) {
      return { ok: false, status: 403, error: 'github_oauth_required' }
    }
    if (!state.installationId) {
      return { ok: false, status: 403, error: 'github_app_installation_required' }
    }
    return null
  }

  private async resolveInstalledRepo(
    state: GitHubWizardSessionState,
    owner: string,
    repo: string
  ): Promise<GitHubProviderRepo | null> {
    const repos = await this.provider.listInstallationRepos({
      installationId: state.installationId!,
      accessToken: state.oauthToken!,
    })
    return (
      repos.find(
        (item) =>
          item.owner.toLowerCase() === owner.toLowerCase() &&
          item.name.toLowerCase() === repo.toLowerCase()
      ) ?? null
    )
  }

  private async authorizeAndPersistBinding(params: {
    workspaceId: string
    targetId: string
    state: GitHubWizardSessionState
    candidateRepo: GitHubProviderRepo
    analysisPerms: DowngradedAnalysisPermissions
  }): Promise<
    WizardActionResult<{
      binding: LinkedRepoBinding
      analysisTokenPermissions: DowngradedAnalysisPermissions
      state: PublicWizardState
    }>
  > {
    const { workspaceId, targetId, state, candidateRepo, analysisPerms } = params
    const onboarding = evaluateGitHubRepoOnboardingPolicy({
      repo: candidateRepo,
      externalGitHubOnboardingEnabled: this.isExternalEnabled(),
    })
    if (!onboarding.allowed) {
      return { ok: false, status: 403, error: onboarding.reason }
    }

    const permCheck = await this.provider.checkUserRepoPermission({
      accessToken: state.oauthToken!,
      operatorLogin: state.operatorLogin!,
      owner: candidateRepo.owner,
      repo: candidateRepo.name,
    })
    if (!permCheck.allowed) {
      return { ok: false, status: 403, error: 'operator_repo_permission_denied' }
    }

    const minted = await this.provider.mintScopedInstallationToken({
      installationId: state.installationId!,
      repositories: [candidateRepo.name],
      permissions: analysisPerms,
    })

    const recorded = await this.repository.recordRepoBinding({
      workspaceId,
      targetId,
      owner: candidateRepo.owner,
      name: candidateRepo.name,
      fullName: candidateRepo.fullName,
      defaultBranch: candidateRepo.defaultBranch,
      installationId: state.installationId!,
      isSandbox: candidateRepo.isSandbox,
    })

    const binding: LinkedRepoBinding = {
      verificationId: recorded.verificationId,
      targetId,
      owner: candidateRepo.owner,
      name: candidateRepo.name,
      fullName: candidateRepo.fullName,
      defaultBranch: candidateRepo.defaultBranch,
      installationId: state.installationId!,
      isSandbox: candidateRepo.isSandbox,
      linkedAt: new Date().toISOString(),
      tokenPermissions: minted.permissions,
    }
    const updated: GitHubWizardSessionState = { ...state, linkedRepo: binding }
    await this.repository.saveWizardState(workspaceId, updated)

    return {
      ok: true,
      binding,
      analysisTokenPermissions: minted.permissions,
      state: toPublicState(updated, this.isExternalEnabled()),
    }
  }
}
