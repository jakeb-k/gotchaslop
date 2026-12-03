import { existsSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { Env } from '@adonisjs/core/env'

function resolveEnvDirectory(): URL {
  const candidates = [
    new URL('../', import.meta.url),
    new URL('../../', import.meta.url),
    new URL('../../../', import.meta.url),
    new URL('../../../../', import.meta.url),
  ]
  for (const dir of candidates) {
    if (existsSync(fileURLToPath(new URL('.env', dir)))) {
      return dir
    }
  }
  return candidates[0]!
}

export default await Env.create(resolveEnvDirectory(), {
  NODE_ENV: Env.schema.enum(['development', 'production', 'test'] as const),
  PORT: Env.schema.number(),
  APP_KEY: Env.schema.string(),
  HOST: Env.schema.string({ format: 'host' }),
  LOG_LEVEL: Env.schema.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']),

  SESSION_DRIVER: Env.schema.enum(['cookie', 'memory'] as const),
  LIMITER_STORE: Env.schema.enum.optional(['database', 'memory'] as const),

  DB_HOST: Env.schema.string({ format: 'host' }),
  DB_PORT: Env.schema.number(),
  DB_USER: Env.schema.string(),
  DB_PASSWORD: Env.schema.string.optional(),
  DB_DATABASE: Env.schema.string(),

  SMTP_HOST: Env.schema.string.optional(),
  SMTP_PORT: Env.schema.number.optional(),
  MAIL_FROM_ADDRESS: Env.schema.string.optional(),
  MAIL_FROM_NAME: Env.schema.string.optional(),

  GITHUB_CLIENT_ID: Env.schema.string.optional(),
  GITHUB_CLIENT_SECRET: Env.schema.string.optional(),
  GITHUB_CALLBACK_URL: Env.schema.string.optional(),

  REDACTION_HMAC_KEY: Env.schema.string.optional(),
  S3_ENDPOINT: Env.schema.string.optional(),
  S3_BUCKET: Env.schema.string.optional(),
  S3_ACCESS_KEY_ID: Env.schema.string.optional(),
  S3_SECRET_ACCESS_KEY: Env.schema.string.optional(),
  APP_URL: Env.schema.string.optional(),
  EXTERNAL_ONBOARDING_ENABLED: Env.schema.string.optional(),
})
