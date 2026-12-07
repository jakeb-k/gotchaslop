import type { HttpContext } from '@adonisjs/core/http'

export default class HomeController {
  async index({ inertia }: HttpContext) {
    return inertia.render('home', {
      stage: 'Browser-First Safety Checks',
      queueDriver: 'Automatic background check queue',
    })
  }
}
