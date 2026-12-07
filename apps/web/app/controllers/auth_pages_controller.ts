import type { HttpContext } from '@adonisjs/core/http'

export default class AuthPagesController {
  /**
   * GET /login — Render the browser sign-in page (or redirect signed-in users to the Hub).
   */
  async login({ auth, response, inertia }: HttpContext) {
    if (await auth.check()) {
      return response.redirect('/audits')
    }

    return inertia.render('auth/access', { initialMode: 'login' })
  }

  /**
   * GET /register — Render the browser account creation page (or redirect signed-in users to the Hub).
   */
  async register({ auth, response, inertia }: HttpContext) {
    if (await auth.check()) {
      return response.redirect('/audits')
    }

    return inertia.render('auth/access', { initialMode: 'register' })
  }
}
