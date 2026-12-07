import { defineConfig } from '@adonisjs/inertia'
import type { DossierPageProps, HubPageProps, QueuePageProps } from '../app/audits/types.js'

const inertiaConfig = defineConfig({
  rootView: 'inertia_layout',
  ssr: {
    enabled: false,
  },
})

export default inertiaConfig

declare module '@adonisjs/inertia/types' {
  export interface InertiaPages {
    home: {
      stage: string
      queueDriver: string
    }
    'auth/access': {
      initialMode: 'login' | 'register'
    }
    'audits/hub': HubPageProps
    'audits/queue': QueuePageProps
    'audits/dossier': DossierPageProps
    'errors/not_found': {
      error: { message: string }
    }
    'errors/server_error': {
      error: { message: string }
    }
  }
}
