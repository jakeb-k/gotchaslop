import type { RepoFileEntry } from '../../repo-analyzer/types.js'
import type { RegressionTestEnvironment } from './types.js'

export interface TargetPathContext {
  location: string
  env: RegressionTestEnvironment
  files?: readonly RepoFileEntry[]
}

export function sanitizeRepoFileLocation(loc: string): string {
  const trimmed = loc.trim()
  if (!trimmed || /^https?:\/\//i.test(trimmed)) return ''
  return trimmed
}

function findRepoFile(
  files: readonly RepoFileEntry[] | undefined,
  filePath: string
): RepoFileEntry | undefined {
  return files?.find((f) => f.path === filePath)
}

function isNonEmptyRepoFile(
  files: readonly RepoFileEntry[] | undefined,
  filePath: string
): boolean {
  const entry = findRepoFile(files, filePath)
  return Boolean(entry && entry.content.trim().length > 0)
}

function resolveExpressSecurityHeaderPath(
  cleanLocation: string,
  files?: readonly RepoFileEntry[]
): string {
  const candidatePath =
    cleanLocation && /\.(ts|js|mjs)$/.test(cleanLocation)
      ? cleanLocation
      : 'src/middleware/security-headers.ts'
  if (!isNonEmptyRepoFile(files, candidatePath)) return candidatePath
  return isNonEmptyRepoFile(files, 'src/middleware/security-headers.ts')
    ? 'src/middleware/gotchaslop-security-headers.ts'
    : 'src/middleware/security-headers.ts'
}

export function resolveSecurityHeadersTargetFile(ctx: TargetPathContext): string {
  const cleanLocation = sanitizeRepoFileLocation(ctx.location)
  if (cleanLocation === 'vercel.json' || findRepoFile(ctx.files, 'vercel.json')) {
    return 'vercel.json'
  }
  if (ctx.env.framework === 'nextjs' || cleanLocation.startsWith('next.config')) {
    return isNonEmptyRepoFile(ctx.files, 'next.config.mjs')
      ? 'lib/gotchaslop-security-headers.ts'
      : 'next.config.mjs'
  }
  if (ctx.env.framework === 'express') {
    return resolveExpressSecurityHeaderPath(cleanLocation, ctx.files)
  }
  return 'vercel.json'
}

export function resolveStripeHandlerTargetFile(ctx: TargetPathContext): string {
  const cleanLocation = sanitizeRepoFileLocation(ctx.location)
  const isNextRoute =
    ctx.env.framework === 'nextjs' ||
    ctx.env.platform === 'v0' ||
    /route\.(ts|js|mjs)$/i.test(cleanLocation)

  if (isNextRoute) {
    const candidatePath =
      cleanLocation && /\.(ts|js|mjs)$/.test(cleanLocation)
        ? cleanLocation
        : 'app/api/webhooks/stripe/route.ts'
    return isNonEmptyRepoFile(ctx.files, candidatePath)
      ? 'lib/gotchaslop-stripe-raw-body.ts'
      : candidatePath
  }

  const candidateExpressPath =
    cleanLocation && /\.(ts|js|mjs)$/.test(cleanLocation)
      ? cleanLocation
      : 'src/routes/stripe-webhook.ts'
  return isNonEmptyRepoFile(ctx.files, candidateExpressPath)
    ? 'src/middleware/gotchaslop-stripe-raw-body.ts'
    : candidateExpressPath
}
