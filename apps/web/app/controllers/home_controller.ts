import type { HttpContext } from '@adonisjs/core/http'

export default class HomeController {
  async index({ inertia }: HttpContext) {
    return inertia.render('home', {
      stage: 'G0 Foundation',
      queueDriver: 'DatabaseQueueDriver (SKIP LOCKED)',
    })
  }
}
