/// <reference path="../config/auth.ts" />
/// <reference path="../config/limiter.ts" />

import { createHash } from 'node:crypto'
import type { HttpContext } from '@adonisjs/core/http'
import limiter from '@adonisjs/limiter/services/main'

function resolveActorThrottleKey(ctx: HttpContext): string {
  const userId = ctx.auth?.user?.id
  return userId !== undefined ? `user:${userId}` : `ip:${ctx.request.ip()}`
}

function resolveNormalizedEmail(ctx: HttpContext): string | null {
  const rawEmail = ctx.request.input('email')
  if (typeof rawEmail !== 'string') {
    return null
  }
  const normalized = rawEmail.trim().toLowerCase()
  return normalized.length > 0 ? normalized : null
}

function resolveLoginThrottleKey(ctx: HttpContext): string {
  const ip = ctx.request.ip()
  const email = resolveNormalizedEmail(ctx)
  if (!email) {
    return `login:${ip}`
  }
  const emailKey = email.length <= 160 ? email : createHash('sha256').update(email).digest('hex')
  return `login:${ip}:${emailKey}`
}

/**
 * Throttle registration attempts per client IP.
 */
export const registerThrottle = limiter.define('register', (ctx) => {
  return limiter.allowRequests(5).every('1 minute').usingKey(`register:${ctx.request.ip()}`)
})

/**
 * Throttle authentication attempts per client IP and normalized email when provided.
 */
export const loginThrottle = limiter.define('login', (ctx) => {
  return limiter.allowRequests(10).every('1 minute').usingKey(resolveLoginThrottleKey(ctx))
})

/**
 * Throttle scan dispatch and pre-scan target authority checks per operator/IP.
 */
export const scanDispatchThrottle = limiter.define('scan_dispatch', (ctx) => {
  return limiter
    .allowRequests(15)
    .every('1 minute')
    .usingKey(`scan_dispatch:${resolveActorThrottleKey(ctx)}`)
})

/**
 * Throttle external target verification probe requests per operator/IP.
 */
export const verificationThrottle = limiter.define('verification', (ctx) => {
  return limiter
    .allowRequests(10)
    .every('1 minute')
    .usingKey(`verification:${resolveActorThrottleKey(ctx)}`)
})
