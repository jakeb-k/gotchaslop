import { defineConfig } from '@adonisjs/inertia'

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
    'errors/not_found': {
      error: { message: string }
    }
    'errors/server_error': {
      error: { message: string }
    }
  }
}
