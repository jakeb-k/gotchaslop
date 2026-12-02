import { randomBytes } from 'node:crypto'
import type { HttpContext } from '@adonisjs/core/http'
import db from '@adonisjs/lucid/services/db'
import { isPgUniqueViolation } from '#exceptions/database_errors'
import User from '#models/user'
import Workspace from '#models/workspace'
import { loginValidator, registerValidator } from '../validators/auth_validator.js'

function buildWorkspaceSlug(name: string): string {
  const base = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64)
  const suffix = randomBytes(4).toString('hex')
  return `${base || 'workspace'}-${suffix}`
}

export default class SessionController {
  /**
   * Register a new operator account and provision its default workspace.
   */
  async register({ request, auth, response }: HttpContext) {
    const payload = await request.validateUsing(registerValidator)
    const workspaceName = payload.workspaceName ?? `${payload.fullName ?? 'Operator'} Workspace`

    let result: { user: User; workspace: Workspace }
    try {
      result = await db.transaction(async (trx) => {
        const user = await User.create(
          {
            fullName: payload.fullName ?? null,
            email: payload.email,
            password: payload.password,
          },
          { client: trx }
        )
        const workspace = await Workspace.create(
          {
            ownerUserId: user.id,
            name: workspaceName,
            slug: buildWorkspaceSlug(workspaceName),
            externalOnboardingEnabled: false,
          },
          { client: trx }
        )
        return { user, workspace }
      })
    } catch (error) {
      if (isPgUniqueViolation(error)) {
        return response.badRequest({ error: 'registration_failed' })
      }
      throw error
    }

    await auth.use('web').login(result.user)
    return response.created({
      user: {
        id: result.user.id,
        email: result.user.email,
        fullName: result.user.fullName,
      },
      workspace: {
        id: result.workspace.id,
        name: result.workspace.name,
        slug: result.workspace.slug,
      },
    })
  }

  /**
   * Authenticate an existing operator using email/password credentials.
   */
  async login({ request, auth, response }: HttpContext) {
    const payload = await request.validateUsing(loginValidator)

    let user: User
    try {
      user = await User.verifyCredentials(payload.email, payload.password)
    } catch {
      return response.unauthorized({ error: 'invalid_credentials' })
    }

    await auth.use('web').login(user)
    const workspace = await Workspace.findBy('ownerUserId', user.id)

    return response.ok({
      user: {
        id: user.id,
        email: user.email,
        fullName: user.fullName,
      },
      workspace: workspace
        ? { id: workspace.id, name: workspace.name, slug: workspace.slug }
        : null,
    })
  }

  /**
   * Destroy the active operator session.
   */
  async logout({ auth, response }: HttpContext) {
    await auth.use('web').logout()
    return response.ok({ ok: true })
  }

  /**
   * Return the authenticated operator and primary workspace.
   */
  async me({ auth, response }: HttpContext) {
    const user = auth.getUserOrFail()
    const workspace = await Workspace.findBy('ownerUserId', user.id)

    return response.ok({
      user: {
        id: user.id,
        email: user.email,
        fullName: user.fullName,
      },
      workspace: workspace
        ? { id: workspace.id, name: workspace.name, slug: workspace.slug }
        : null,
    })
  }
}
