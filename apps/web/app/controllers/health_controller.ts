import type { HttpContext } from '@adonisjs/core/http'

export default class HealthController {
  async index({ response }: HttpContext) {
    return response.ok({
      status: 'ok',
      service: 'gotchaslop-web',
      timestamp: new Date().toISOString(),
    })
  }
}
