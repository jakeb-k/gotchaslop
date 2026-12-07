import { randomBytes } from 'node:crypto'
import { Redactor } from '@gotchaslop/audit-engine/redactor'
import {
  buildFixPrPlan,
  InMemoryFixPrWriter,
  type FixPrPlan,
  type GitHubFixPrWriter,
} from '@gotchaslop/audit-engine/remediation'
import {
  SandboxGitHubProviderAdapter,
  type GitHubProviderAdapter,
} from '../../github/github_provider_adapter.js'
import { resolveRemediationProviderAndWriter } from './remediation_provider_resolver.js'
import {
  evaluateGitHubRepoOnboardingPolicy,
  ForbiddenGitHubPermissionError,
  isExternalGitHubOnboardingEnabled,
  PR_WRITE_TOKEN_PERMISSIONS,
} from '../../github/github_token_policy.js'
import { LucidRemediationRepository } from '../repositories/lucid_remediation_repository.js'
import type { RemediationRepository } from '../repositories/remediation_repository.js'
import {
  reconstructAuditFinding,
  type CreatePrRemediationOutcome,
  type ListRemediationsOutcome,
  type PlanRemediationOutcome,
  type RemediationFindingContext,
  type RemediationPlanRequestOptions,
} from '../types.js'

export interface RemediationServiceOptions {
  githubProvider?: GitHubProviderAdapter
  prWriter?: GitHubFixPrWriter
  redactionServerKey?: string
  externalGitHubOnboardingEnabled?: boolean
  redactor?: Redactor
}

/**
 * Orchestrates Fix PR planning, adaptive regression-test generation, workspace
 * IDOR & G3 sandbox-only repo enforcement, and scoped PR-write token minting
 * strictly during PR creation (Contracts C07, C08, C09).
 */
export class RemediationService {
  private readonly fallbackKey: string
  private readonly githubProvider: GitHubProviderAdapter
  private readonly prWriter: GitHubFixPrWriter
  private readonly redactor: Redactor

  constructor(
    private readonly repository: RemediationRepository = new LucidRemediationRepository(),
    private readonly options: RemediationServiceOptions = {}
  ) {
    this.fallbackKey = randomBytes(32).toString('hex')
    this.githubProvider = options.githubProvider ?? new SandboxGitHubProviderAdapter()
    this.prWriter = options.prWriter ?? new InMemoryFixPrWriter()
    this.redactor = options.redactor ?? new Redactor()
  }

  private getServerKey(): string {
    return (
      this.options.redactionServerKey ??
      process.env.REDACTION_HMAC_KEY ??
      process.env.APP_KEY ??
      this.fallbackKey
    )
  }

  private async loadAuthorizedFinding(
    workspaceId: string,
    findingId: string
  ): Promise<
    | { ok: true; context: RemediationFindingContext }
    | { ok: false; status: 403 | 404; error: 'finding_not_found' | 'forbidden_workspace' }
  > {
    const context = await this.repository.findFindingContext(findingId)
    if (!context) {
      return { ok: false, status: 404, error: 'finding_not_found' }
    }
    if (context.workspaceId !== workspaceId) {
      return { ok: false, status: 403, error: 'forbidden_workspace' }
    }
    return { ok: true, context }
  }

  private buildPlanFromContext(
    context: RemediationFindingContext,
    reqOptions: RemediationPlanRequestOptions
  ): FixPrPlan {
    const finding = reconstructAuditFinding(context)
    return buildFixPrPlan({
      finding,
      files: reqOptions.files,
      platform: reqOptions.platform,
      framework: reqOptions.framework,
      hasCiWorkflows: reqOptions.hasCiWorkflows,
      baseBranch: reqOptions.baseBranch?.trim() || context.linkedRepo?.defaultBranch,
      redactionContext: {
        targetId: context.targetId,
        serverKey: this.getServerKey(),
      },
      redactor: this.redactor,
    })
  }

  private isExternalEnabled(context: RemediationFindingContext): boolean {
    const envExternalEnabled =
      this.options.externalGitHubOnboardingEnabled ?? isExternalGitHubOnboardingEnabled()
    return envExternalEnabled && context.workspaceExternalOnboardingEnabled
  }

  private checkRepoCreationPolicy(context: RemediationFindingContext):
    | { ok: true }
    | {
        ok: false
        status: 403 | 422
        error: 'repository_not_linked' | 'external_github_onboarding_disabled'
      } {
    if (!context.linkedRepo) {
      return { ok: false, status: 422, error: 'repository_not_linked' }
    }
    const policy = evaluateGitHubRepoOnboardingPolicy({
      repo: context.linkedRepo,
      externalGitHubOnboardingEnabled: this.isExternalEnabled(context),
    })
    if (!policy.allowed) {
      return { ok: false, status: 403, error: policy.reason }
    }
    return { ok: true }
  }

  /**
   * Generates a Fix PR plan + adaptive regression tests and persists a `'planned'`
   * record without minting any GitHub write token.
   */
  async planForFinding(
    input: { workspaceId: string; findingId: string } & RemediationPlanRequestOptions
  ): Promise<PlanRemediationOutcome> {
    const authResult = await this.loadAuthorizedFinding(input.workspaceId, input.findingId)
    if (!authResult.ok) return authResult

    const plan = this.buildPlanFromContext(authResult.context, input)
    const saved = await this.repository.createPlan({
      workspaceId: input.workspaceId,
      scanExecutionId: authResult.context.scanExecutionId,
      findingId: input.findingId,
      confidenceLevel: plan.score.confidenceLevel,
      regressionRiskTier: plan.score.regressionRiskTier,
      status: 'planned',
      prUrl: null,
      prNumber: null,
      branchName: null,
      builderPrompt: plan.builderPrompt.promptText,
      proposedTests: plan.proposedRegressionTests,
    })

    return { ok: true, remediationPlan: saved, fixPrPlan: plan }
  }

  /**
   * Enforces workspace ownership + G3 sandbox-only repo guard, mints a short-lived
   * scoped PR-write token (`contents: write`, `pull_requests: write`, NO `workflows: write`)
   * ONLY during PR creation, opens the PR (Draft when high-risk or CI absent), and persists status.
   */
  async createPrForFinding(
    input: { workspaceId: string; findingId: string } & RemediationPlanRequestOptions
  ): Promise<CreatePrRemediationOutcome> {
    const authResult = await this.loadAuthorizedFinding(input.workspaceId, input.findingId)
    if (!authResult.ok) return authResult

    const { context } = authResult
    const policyCheck = this.checkRepoCreationPolicy(context)
    if (!policyCheck.ok) return policyCheck

    const plan = this.buildPlanFromContext(context, input)
    if (!plan.canOpenPr || plan.patches.length === 0) {
      return { ok: false, status: 422, error: 'no_automated_patches_available' }
    }

    const existingPlans = await this.repository.listPlansForFinding(
      input.workspaceId,
      input.findingId
    )
    const existingOpen = existingPlans.find(
      (p) => p.status === 'pr_opened' || p.status === 'draft_pr_opened'
    )
    if (existingOpen) {
      return {
        ok: true,
        idempotent: true,
        remediationPlan: existingOpen,
        fixPrPlan: plan,
        pr: {
          prUrl: existingOpen.prUrl ?? '',
          prNumber: existingOpen.prNumber ?? 0,
          branchName: existingOpen.branchName ?? plan.branchName,
          commitSha: '',
          isDraft: existingOpen.status === 'draft_pr_opened',
        },
      }
    }

    return this.mintAndExecutePrCreation(context, plan, input.baseBranch)
  }

  private resolveProviderAndWriter(context: RemediationFindingContext) {
    return resolveRemediationProviderAndWriter({
      context,
      externalEnabled: this.isExternalEnabled(context),
      injectedProvider: this.options.githubProvider,
      injectedWriter: this.options.prWriter,
      defaultProvider: this.githubProvider,
      defaultWriter: this.prWriter,
    })
  }

  private async recordFailedPlan(context: RemediationFindingContext, plan: FixPrPlan) {
    return this.repository.createPlan({
      workspaceId: context.workspaceId,
      scanExecutionId: context.scanExecutionId,
      findingId: context.id,
      confidenceLevel: plan.score.confidenceLevel,
      regressionRiskTier: plan.score.regressionRiskTier,
      status: 'failed',
      prUrl: null,
      prNumber: null,
      branchName: null,
      builderPrompt: plan.builderPrompt.promptText,
      proposedTests: plan.proposedRegressionTests,
    })
  }

  private async mintAndExecutePrCreation(
    context: RemediationFindingContext,
    plan: FixPrPlan,
    requestedBaseBranch?: string
  ): Promise<CreatePrRemediationOutcome> {
    const linkedRepo = context.linkedRepo!
    const resolved = this.resolveProviderAndWriter(context)
    if (!resolved.ok) return resolved
    const { provider, writer } = resolved

    let mintedToken: string
    try {
      const minted = await provider.mintScopedPrWriteToken({
        installationId: linkedRepo.installationId,
        repositories: [linkedRepo.name],
        permissions: PR_WRITE_TOKEN_PERMISSIONS,
      })
      mintedToken = minted.token
    } catch (error) {
      if (error instanceof ForbiddenGitHubPermissionError) {
        return { ok: false, status: 403, error: error.code }
      }
      const failedRecord = await this.recordFailedPlan(context, plan)
      return {
        ok: false,
        status: 502,
        error: 'github_pr_creation_failed',
        remediationPlan: failedRecord,
      }
    }

    let pr: Awaited<ReturnType<GitHubFixPrWriter['createFixPr']>>
    try {
      pr = await writer.createFixPr({
        owner: linkedRepo.owner,
        repo: linkedRepo.name,
        baseBranch: requestedBaseBranch?.trim() || linkedRepo.defaultBranch,
        branchName: plan.branchName,
        commitMessage: plan.commitMessage,
        prTitle: plan.prTitle,
        prBody: plan.prBody,
        isDraft: plan.isDraft,
        patches: plan.patches,
        token: mintedToken,
      })
    } catch {
      const failedRecord = await this.recordFailedPlan(context, plan)
      return {
        ok: false,
        status: 502,
        error: 'github_pr_creation_failed',
        remediationPlan: failedRecord,
      }
    }

    const saved = await this.repository.createPlan({
      workspaceId: context.workspaceId,
      scanExecutionId: context.scanExecutionId,
      findingId: context.id,
      confidenceLevel: plan.score.confidenceLevel,
      regressionRiskTier: plan.score.regressionRiskTier,
      status: pr.isDraft ? 'draft_pr_opened' : 'pr_opened',
      prUrl: pr.prUrl,
      prNumber: pr.prNumber,
      branchName: pr.branchName,
      builderPrompt: plan.builderPrompt.promptText,
      proposedTests: plan.proposedRegressionTests,
    })
    return { ok: true, remediationPlan: saved, fixPrPlan: plan, pr }
  }

  /**
   * Lists workspace-scoped remediation plans for a finding without minting any token.
   */
  async listForFinding(input: {
    workspaceId: string
    findingId: string
  }): Promise<ListRemediationsOutcome> {
    const authResult = await this.loadAuthorizedFinding(input.workspaceId, input.findingId)
    if (!authResult.ok) return authResult

    const remediations = await this.repository.listPlansForFinding(
      input.workspaceId,
      input.findingId
    )
    return { ok: true, remediations }
  }
}
