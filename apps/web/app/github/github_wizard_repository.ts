import { randomUUID } from 'node:crypto'
import type { DowngradedAnalysisPermissions, GitHubPermissionMap } from './github_token_policy.js'

export interface LinkedRepoBinding {
  verificationId: string
  targetId: string
  owner: string
  name: string
  fullName: string
  defaultBranch: string
  installationId: string
  isSandbox: boolean
  linkedAt: string
  tokenPermissions: DowngradedAnalysisPermissions
}

export interface GitHubWizardSessionState {
  oauthConnected: boolean
  operatorLogin: string | null
  operatorUserId: string | null
  oauthScopes: string[]
  oauthToken: string | null
  installationId: string | null
  repositorySelection: 'only_selected' | null
  grantedPermissions: GitHubPermissionMap | null
  linkedRepo: LinkedRepoBinding | null
}

export interface WizardTargetRecord {
  id: string
  workspaceId: string
  url: string
  kind: 'synthetic_showcase' | 'external_url'
  verificationStatus: 'pre_authorized' | 'unverified' | 'verified' | 'revoked'
}

export interface RecordRepoBindingInput {
  workspaceId: string
  targetId: string
  owner: string
  name: string
  fullName: string
  defaultBranch: string
  installationId: string
  isSandbox: boolean
}

export interface GitHubWizardRepository {
  getWizardState(workspaceId: string): Promise<GitHubWizardSessionState>
  saveWizardState(workspaceId: string, state: GitHubWizardSessionState): Promise<void>
  findTargetById(targetId: string): Promise<WizardTargetRecord | null>
  recordRepoBinding(input: RecordRepoBindingInput): Promise<{ verificationId: string }>
}

export function createEmptyWizardState(): GitHubWizardSessionState {
  return {
    oauthConnected: false,
    operatorLogin: null,
    operatorUserId: null,
    oauthScopes: [],
    oauthToken: null,
    installationId: null,
    repositorySelection: null,
    grantedPermissions: null,
    linkedRepo: null,
  }
}

/**
 * In-memory repository for K08 GitHub App wizard unit and policy tests.
 */
export class InMemoryGitHubWizardRepository implements GitHubWizardRepository {
  private readonly states = new Map<string, GitHubWizardSessionState>()
  private readonly targets = new Map<string, WizardTargetRecord>()
  readonly verifications: Array<RecordRepoBindingInput & { verificationId: string }> = []

  constructor(seedTargets: readonly WizardTargetRecord[] = []) {
    for (const target of seedTargets) {
      this.targets.set(target.id, { ...target })
    }
  }

  async getWizardState(workspaceId: string): Promise<GitHubWizardSessionState> {
    const existing = this.states.get(workspaceId)
    return existing ? { ...existing } : createEmptyWizardState()
  }

  async saveWizardState(workspaceId: string, state: GitHubWizardSessionState): Promise<void> {
    this.states.set(workspaceId, { ...state })
  }

  async findTargetById(targetId: string): Promise<WizardTargetRecord | null> {
    const found = this.targets.get(targetId)
    return found ? { ...found } : null
  }

  async recordRepoBinding(input: RecordRepoBindingInput): Promise<{ verificationId: string }> {
    const verificationId = randomUUID()
    this.verifications.push({ ...input, verificationId })
    const target = this.targets.get(input.targetId)
    if (target && target.kind === 'external_url' && !input.isSandbox) {
      target.verificationStatus = 'verified'
    }
    return { verificationId }
  }
}
