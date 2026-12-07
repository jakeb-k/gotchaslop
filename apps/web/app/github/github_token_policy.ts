export type GitHubPermissionAccess = 'read' | 'write' | 'admin'

export type GitHubPermissionMap = Record<string, GitHubPermissionAccess | undefined>

export type DowngradedAnalysisPermissions = {
  readonly contents: 'read'
  readonly metadata: 'read'
}

export type PrWriteTokenPermissions = {
  readonly contents: 'write'
  readonly pull_requests: 'write'
  readonly metadata: 'read'
}

export const ANALYSIS_TOKEN_PERMISSIONS: DowngradedAnalysisPermissions = Object.freeze({
  contents: 'read',
  metadata: 'read',
})

export const PR_WRITE_TOKEN_PERMISSIONS: PrWriteTokenPermissions = Object.freeze({
  contents: 'write',
  pull_requests: 'write',
  metadata: 'read',
})

export const GITHUB_APP_INSTALL_PERMISSIONS = Object.freeze({
  contents: 'write',
  pull_requests: 'write',
  metadata: 'read',
} as const)

export type GitHubTokenPolicyErrorCode =
  | 'forbidden_workflows_write_permission'
  | 'forbidden_analysis_permission'
  | 'forbidden_pr_write_permission'

export class ForbiddenGitHubPermissionError extends Error {
  readonly code: GitHubTokenPolicyErrorCode

  constructor(code: GitHubTokenPolicyErrorCode, message: string) {
    super(message)
    this.name = 'ForbiddenGitHubPermissionError'
    this.code = code
  }
}

/**
 * Explicitly rejects `workflows: 'write'` and `workflows: 'admin'` anywhere in
 * requested or granted GitHub App permissions (C07 security boundary).
 */
export function assertNoWorkflowsWritePermission(permissions: GitHubPermissionMap): void {
  if (permissions.workflows === 'write' || permissions.workflows === 'admin') {
    throw new ForbiddenGitHubPermissionError(
      'forbidden_workflows_write_permission',
      `GitHub App policy forbids workflows: ${permissions.workflows} permission.`
    )
  }
}

/**
 * Enforces least-privilege downgraded read-only permissions (`contents: read`,
 * `metadata: read`) for repository static analysis tokens and rejects
 * `workflows: write` or any elevated write scope.
 */
export function buildAnalysisTokenPermissions(
  requested?: GitHubPermissionMap
): DowngradedAnalysisPermissions {
  if (!requested) {
    return ANALYSIS_TOKEN_PERMISSIONS
  }

  assertNoWorkflowsWritePermission(requested)

  for (const [scope, level] of Object.entries(requested)) {
    if (level === undefined) continue
    const isAllowedScope = scope === 'contents' || scope === 'metadata'
    if (!isAllowedScope || level !== 'read') {
      throw new ForbiddenGitHubPermissionError(
        'forbidden_analysis_permission',
        `Analysis tokens only permit read-only contents/metadata; rejected "${scope}: ${level}".`
      )
    }
  }

  return ANALYSIS_TOKEN_PERMISSIONS
}

/**
 * Enforces least-privilege Fix PR creation permissions (`contents: write`,
 * `pull_requests: write`, `metadata: read`) and rejects `workflows: write` or
 * any admin/unexpected scope.
 */
export function buildPrWriteTokenPermissions(
  requested?: GitHubPermissionMap
): PrWriteTokenPermissions {
  if (!requested) {
    return PR_WRITE_TOKEN_PERMISSIONS
  }

  assertNoWorkflowsWritePermission(requested)

  for (const [scope, level] of Object.entries(requested)) {
    if (level === undefined) continue
    const allowed =
      (scope === 'contents' && level === 'write') ||
      (scope === 'pull_requests' && level === 'write') ||
      (scope === 'metadata' && level === 'read')
    if (!allowed) {
      throw new ForbiddenGitHubPermissionError(
        'forbidden_pr_write_permission',
        `PR write tokens only permit contents: write, pull_requests: write, metadata: read; rejected "${scope}: ${level}".`
      )
    }
  }

  return PR_WRITE_TOKEN_PERMISSIONS
}

export function isExternalGitHubOnboardingEnabled(
  envFlag: string | undefined = process.env.EXTERNAL_GITHUB_ONBOARDING_ENABLED
): boolean {
  return envFlag === 'true'
}

export interface RepoOnboardingCandidate {
  owner?: string
  name?: string
  fullName?: string
  isSandbox?: boolean
  providerKind?: 'local_sandbox' | 'github'
}

const SANDBOX_FULL_NAMES = new Set([
  'vibe-saas-broken',
  'sandbox/vibe-saas-broken',
  'local-git/vibe-saas-broken',
  'gotchaslop-sandbox/vibe-saas-broken',
])

export function isSandboxRepositoryRef(repo: RepoOnboardingCandidate): boolean {
  const fullName = (
    repo.fullName ?? (repo.owner && repo.name ? `${repo.owner}/${repo.name}` : (repo.name ?? ''))
  )
    .trim()
    .toLowerCase()

  if (repo.providerKind === 'github') {
    return false
  }
  if (repo.isSandbox === true) {
    return SANDBOX_FULL_NAMES.has(fullName) || repo.name?.toLowerCase() === 'vibe-saas-broken'
  }
  return repo.providerKind === 'local_sandbox' && SANDBOX_FULL_NAMES.has(fullName)
}

export type RepoOnboardingPolicyDecision =
  | { allowed: true; reason: 'sandbox_repository' | 'external_onboarding_enabled' }
  | { allowed: false; reason: 'external_github_onboarding_disabled' }

/**
 * Enforces the G3 sandbox-only restriction: external GitHub repositories fail
 * closed with `external_github_onboarding_disabled` unless G4 ToS/DPA sign-off
 * (`EXTERNAL_GITHUB_ONBOARDING_ENABLED === 'true'`) is active.
 */
export function evaluateGitHubRepoOnboardingPolicy(input: {
  repo: RepoOnboardingCandidate
  externalGitHubOnboardingEnabled?: boolean
}): RepoOnboardingPolicyDecision {
  if (isSandboxRepositoryRef(input.repo)) {
    return { allowed: true, reason: 'sandbox_repository' }
  }

  const externalEnabled =
    input.externalGitHubOnboardingEnabled ?? isExternalGitHubOnboardingEnabled()

  if (externalEnabled) {
    return { allowed: true, reason: 'external_onboarding_enabled' }
  }

  return { allowed: false, reason: 'external_github_onboarding_disabled' }
}
