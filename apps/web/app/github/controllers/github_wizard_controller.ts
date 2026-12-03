import type { HttpContext } from '@adonisjs/core/http'
import Workspace from '#models/workspace'
import {
  GitHubRestProviderAdapter,
  SandboxGitHubProviderAdapter,
  type GitHubProviderAdapter,
} from '../github_provider_adapter.js'
import {
  ForbiddenGitHubPermissionError,
  isExternalGitHubOnboardingEnabled,
} from '../github_token_policy.js'
import { GitHubWizardService, type WizardActionResult } from '../github_wizard_service.js'
import { LucidGitHubWizardRepository } from '../lucid_github_wizard_repository.js'
import {
  installAppValidator,
  linkRepoValidator,
  verifyOAuthValidator,
} from '../validators/github_wizard_validator.js'

async function resolveActorWorkspace(auth: HttpContext['auth']): Promise<Workspace | null> {
  const user = auth.getUserOrFail()
  return Workspace.findBy('ownerUserId', user.id)
}

function isWorkspaceExternalOnboardingAllowed(workspace: Workspace): boolean {
  return isExternalGitHubOnboardingEnabled() && workspace.externalOnboardingEnabled === true
}

function createProviderAdapter(externalOnboardingAllowed: boolean): GitHubProviderAdapter {
  const appId = process.env.GITHUB_APP_ID
  const privateKey = process.env.GITHUB_APP_PRIVATE_KEY
  if (externalOnboardingAllowed && appId && privateKey) {
    return new GitHubRestProviderAdapter({
      appId,
      appPrivateKeyPem: privateKey,
    })
  }
  return new SandboxGitHubProviderAdapter()
}

function buildWizardService(
  session: HttpContext['session'],
  workspace: Workspace
): GitHubWizardService {
  const externalOnboardingAllowed = isWorkspaceExternalOnboardingAllowed(workspace)
  const repository = new LucidGitHubWizardRepository({
    get: (key) => session.get(key),
    put: (key, value) => {
      if (value !== null && typeof value === 'object') {
        session.put(key, value as Record<string, unknown>)
      } else if (
        typeof value === 'string' ||
        typeof value === 'number' ||
        typeof value === 'boolean'
      ) {
        session.put(key, value)
      } else {
        session.forget(key)
      }
    },
  })
  return new GitHubWizardService(repository, createProviderAdapter(externalOnboardingAllowed), {
    externalGitHubOnboardingEnabled: externalOnboardingAllowed,
  })
}

function respondWizardFailure(
  response: HttpContext['response'],
  failure: Extract<WizardActionResult<unknown>, { ok: false }>
) {
  switch (failure.status) {
    case 400:
      return response.badRequest({ error: failure.error })
    case 404:
      return response.notFound({ error: failure.error })
    case 422:
      return response.unprocessableEntity({ error: failure.error })
    default:
      return response.forbidden({ error: failure.error })
  }
}

export default class GithubWizardController {
  /**
   * GET /github/wizard/state — Return current 3-step GitHub App wizard status.
   */
  async state({ auth, session, response }: HttpContext) {
    const workspace = await resolveActorWorkspace(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const service = buildWizardService(session, workspace)
    const wizardState = await service.getWizardState(workspace.id)
    return response.ok({ state: wizardState })
  }

  /**
   * POST /github/wizard/oauth/verify — Step 1: Verify user-to-server GitHub OAuth.
   */
  async verifyOAuth({ auth, request, session, response }: HttpContext) {
    const workspace = await resolveActorWorkspace(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const payload = await request.validateUsing(verifyOAuthValidator)
    const service = buildWizardService(session, workspace)
    const result = await service.verifyUserOAuth({
      workspaceId: workspace.id,
      accessToken: payload.accessToken,
    })

    if (!result.ok) {
      return respondWizardFailure(response, result)
    }
    return response.ok({ state: result.state })
  }

  /**
   * POST /github/wizard/install — Step 2: Handle "Only select repositories" callback.
   */
  async install({ auth, request, session, response }: HttpContext) {
    const workspace = await resolveActorWorkspace(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const payload = await request.validateUsing(installAppValidator)
    const service = buildWizardService(session, workspace)

    try {
      const result = await service.completeAppInstallation({
        workspaceId: workspace.id,
        installationId: payload.installationId,
        repositorySelection: payload.repositorySelection,
      })

      if (!result.ok) {
        return respondWizardFailure(response, result)
      }
      return response.ok({ state: result.state })
    } catch (error) {
      if (error instanceof ForbiddenGitHubPermissionError) {
        return response.forbidden({ error: error.code, message: error.message })
      }
      if (error instanceof Error && error.message === 'github_app_installation_not_found') {
        return response.notFound({ error: 'github_app_installation_not_found' })
      }
      throw error
    }
  }

  /**
   * GET /github/wizard/repos — Step 3a: List visual repo cards with policy & OAuth checks.
   */
  async repos({ auth, session, response }: HttpContext) {
    const workspace = await resolveActorWorkspace(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const service = buildWizardService(session, workspace)
    const result = await service.listSelectableRepos({ workspaceId: workspace.id })
    if (!result.ok) {
      return respondWizardFailure(response, result)
    }
    return response.ok({ repos: result.repos })
  }

  /**
   * POST /github/wizard/link — Step 3b: Link selected repository to target using
   * downgraded read-only analysis permissions (`contents: read, metadata: read`).
   */
  async link({ auth, request, session, response }: HttpContext) {
    const workspace = await resolveActorWorkspace(auth)
    if (!workspace) {
      return response.forbidden({ error: 'workspace_not_found' })
    }

    const payload = await request.validateUsing(linkRepoValidator)
    const service = buildWizardService(session, workspace)

    try {
      const result = await service.linkRepositoryToTarget({
        workspaceId: workspace.id,
        targetId: payload.targetId,
        owner: payload.owner,
        repo: payload.repo,
        requestedPermissions: payload.permissions,
      })

      if (!result.ok) {
        return respondWizardFailure(response, result)
      }
      return response.created({
        binding: result.binding,
        analysisTokenPermissions: result.analysisTokenPermissions,
        state: result.state,
      })
    } catch (error) {
      if (error instanceof ForbiddenGitHubPermissionError) {
        return response.forbidden({ error: error.code, message: error.message })
      }
      throw error
    }
  }
}
