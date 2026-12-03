import type { OperatorRepoPermissionLevel } from './github_provider_adapter.js'
import type { GitHubWizardSessionState, LinkedRepoBinding } from './github_wizard_repository.js'

export interface PublicWizardState {
  currentStep: 1 | 2 | 3 | 'completed'
  oauthConnected: boolean
  operatorLogin: string | null
  oauthScopes: string[]
  installationId: string | null
  repositorySelection: 'only_selected' | null
  externalGitHubOnboardingEnabled: boolean
  linkedRepo: LinkedRepoBinding | null
}

export interface RepoCardItem {
  id: string
  owner: string
  name: string
  fullName: string
  defaultBranch: string
  isPrivate: boolean
  isSandbox: boolean
  providerKind: 'local_sandbox' | 'github'
  operatorPermission: OperatorRepoPermissionLevel
  selectable: boolean
  blockedReason: string | null
}

export type WizardActionResult<T> =
  ({ ok: true } & T) | { ok: false; status: 400 | 403 | 404 | 422; error: string }

export interface GitHubWizardServiceOptions {
  externalGitHubOnboardingEnabled?: boolean
}

export function deriveWizardStep(
  state: GitHubWizardSessionState
): PublicWizardState['currentStep'] {
  if (state.linkedRepo) return 'completed'
  if (state.oauthConnected && state.installationId) return 3
  if (state.oauthConnected) return 2
  return 1
}

export function toPublicState(
  state: GitHubWizardSessionState,
  externalEnabled: boolean
): PublicWizardState {
  return {
    currentStep: deriveWizardStep(state),
    oauthConnected: state.oauthConnected,
    operatorLogin: state.operatorLogin,
    oauthScopes: [...state.oauthScopes],
    installationId: state.installationId,
    repositorySelection: state.repositorySelection,
    externalGitHubOnboardingEnabled: externalEnabled,
    linkedRepo: state.linkedRepo ? { ...state.linkedRepo } : null,
  }
}
