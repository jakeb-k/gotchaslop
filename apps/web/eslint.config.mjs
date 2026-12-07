import { configApp } from '@adonisjs/eslint-config'
import jsxA11y from 'eslint-plugin-jsx-a11y'

export default configApp(
  {
    ignores: ['build/**', 'public/assets/**', '.adonisjs/**'],
  },
  {
    ...jsxA11y.flatConfigs.recommended,
    files: ['inertia/**/*.{ts,tsx}'],
    rules: {
      ...jsxA11y.flatConfigs.recommended.rules,
      // Plain href navigation via @inertiajs/react; @adonisjs/inertia/react Link requires TuyauProvider
      '@adonisjs/prefer-adonisjs-inertia-link': 'off',
    },
  },
  {
    files: ['app/**/*.ts', 'commands/**/*.ts', 'inertia/**/*.{ts,tsx}'],
    rules: {
      'complexity': ['error', 12],
      'max-depth': ['error', 3],
      'max-params': ['error', 4],
      'max-lines-per-function': ['error', { max: 80, skipBlankLines: true, skipComments: true }],
      'max-lines': ['error', { max: 300, skipBlankLines: true, skipComments: true }],
      '@typescript-eslint/no-explicit-any': 'error',
    },
  }
)
