/// <reference path="../../adonisrc.ts" />
/// <reference path="../../config/inertia.ts" />

import '../css/app.css'
import type { ComponentType } from 'react'
import { createRoot } from 'react-dom/client'
import { createInertiaApp } from '@inertiajs/react'
import { resolvePageComponent } from '@adonisjs/inertia/helpers'

const appName = import.meta.env.VITE_APP_NAME || 'GotchaSlop'

createInertiaApp({
  progress: { color: '#38bdf8' },

  title: (title) => (title ? `${title} — ${appName}` : appName),

  resolve: async (name) => {
    const page = await resolvePageComponent(
      `../pages/${name}.tsx`,
      import.meta.glob<{ default: ComponentType }>('../pages/**/*.tsx')
    )
    return page.default
  },

  setup({ el, App, props }) {
    createRoot(el).render(<App {...props} />)
  },
})
