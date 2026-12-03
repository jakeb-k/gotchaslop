import { DateTime } from 'luxon'
import Target from '#models/target'
import TargetVerification from '#models/target_verification'
import {
  createEmptyWizardState,
  type GitHubWizardRepository,
  type GitHubWizardSessionState,
  type RecordRepoBindingInput,
  type WizardTargetRecord,
} from './github_wizard_repository.js'

export interface WizardSessionStore {
  get(key: string): unknown
  put(key: string, value: unknown): void
}

/**
 * Lucid-backed GitHub wizard repository persisting durable `github_repo_binding`
 * proofs in PostgreSQL (`target_verifications`) and wizard OAuth/install state
 * in the authenticated workspace session.
 */
export class LucidGitHubWizardRepository implements GitHubWizardRepository {
  constructor(private readonly sessionStore: WizardSessionStore) {}

  private sessionKey(workspaceId: string): string {
    return `github_wizard_${workspaceId}`
  }

  async getWizardState(workspaceId: string): Promise<GitHubWizardSessionState> {
    const raw = this.sessionStore.get(this.sessionKey(workspaceId))
    if (!raw || typeof raw !== 'object') {
      return createEmptyWizardState()
    }
    return {
      ...createEmptyWizardState(),
      ...(raw as Partial<GitHubWizardSessionState>),
    }
  }

  async saveWizardState(workspaceId: string, state: GitHubWizardSessionState): Promise<void> {
    this.sessionStore.put(this.sessionKey(workspaceId), state)
  }

  async findTargetById(targetId: string): Promise<WizardTargetRecord | null> {
    const target = await Target.find(targetId)
    if (!target) return null
    return {
      id: target.id,
      workspaceId: target.workspaceId,
      url: target.url,
      kind: target.kind,
      verificationStatus: target.verificationStatus,
    }
  }

  async recordRepoBinding(input: RecordRepoBindingInput): Promise<{ verificationId: string }> {
    const bindingToken =
      `github:${input.fullName}@${input.defaultBranch}#inst=${input.installationId}`.slice(0, 255)

    const verification = await TargetVerification.create({
      targetId: input.targetId,
      workspaceId: input.workspaceId,
      method: 'github_repo_binding',
      token: bindingToken,
      status: 'verified',
      verifiedAt: DateTime.utc(),
      revokedAt: null,
    })

    const target = await Target.find(input.targetId)
    if (
      target &&
      target.workspaceId === input.workspaceId &&
      target.kind === 'external_url' &&
      !input.isSandbox
    ) {
      target.verificationStatus = 'verified'
      await target.save()
    }

    return { verificationId: verification.id }
  }
}
