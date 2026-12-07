import type { AppFrameworkStack, RepoFileEntry } from '../../repo-analyzer/types.js'
import type { FixPrFilePatch } from './types.js'

function findRepoFile(
  files: readonly RepoFileEntry[] | undefined,
  path: string
): RepoFileEntry | undefined {
  return files?.find((f) => f.path === path)
}

function isUrlLike(location: string): boolean {
  return /^https?:\/\//i.test(location.trim())
}

function buildVercelHeaderPatch(existingContent?: string): FixPrFilePatch | null {
  let parsed: Record<string, unknown> = {}
  if (existingContent !== undefined && existingContent.trim().length > 0) {
    try {
      const candidate = JSON.parse(existingContent) as unknown
      if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
        return null
      }
      parsed = candidate as Record<string, unknown>
    } catch {
      return null
    }
  }

  const existingHeaders = Array.isArray(parsed.headers)
    ? (parsed.headers as Array<{ source?: string; headers?: Array<{ key: string; value: string }> }>)
    : []
  const cleanedRules = existingHeaders.map((rule) => ({
    ...rule,
    headers: (rule.headers ?? []).filter(
      (h) =>
        !(h.key.toLowerCase() === 'x-frame-options' && h.value.trim().toUpperCase() === 'DENY') &&
        h.key.toLowerCase() !== 'x-content-type-options' &&
        h.key.toLowerCase() !== 'referrer-policy'
    ),
  }))

  const safeHeaders = [
    { key: 'X-Content-Type-Options', value: 'nosniff' },
    { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  ]
  const rootRule = cleanedRules.find((r) => r.source === '/(.*)')
  if (rootRule) {
    rootRule.headers = [...(rootRule.headers ?? []), ...safeHeaders]
  } else {
    cleanedRules.push({ source: '/(.*)', headers: safeHeaders })
  }

  return {
    path: 'vercel.json',
    mode: 'upsert',
    content: `${JSON.stringify({ ...parsed, headers: cleanedRules }, null, 2)}\n`,
    sha: undefined,
    description:
      'Set X-Content-Type-Options: nosniff and Referrer-Policy: strict-origin-when-cross-origin in vercel.json without X-Frame-Options: DENY.',
  }
}

function buildNextJsHeaderPatch(files?: readonly RepoFileEntry[]): FixPrFilePatch {
  const existingConfig = findRepoFile(files, 'next.config.mjs')
  if (existingConfig && existingConfig.content.trim().length > 0) {
    return {
      path: 'lib/gotchaslop-security-headers.ts',
      mode: 'upsert',
      content: [
        `// Non-destructive companion helper: merge SAFE_SECURITY_HEADERS into your existing next.config.mjs headers().`,
        `export const SAFE_SECURITY_HEADERS = [`,
        `  { key: 'X-Content-Type-Options', value: 'nosniff' },`,
        `  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },`,
        `] as const`,
        '',
      ].join('\n'),
      sha: undefined,
      description:
        'Add non-destructive SAFE_SECURITY_HEADERS helper in lib/gotchaslop-security-headers.ts without overwriting existing next.config.mjs.',
    }
  }
  return {
    path: 'next.config.mjs',
    mode: 'upsert',
    content: [
      `/** @type {import('next').NextConfig} */`,
      `const nextConfig = {`,
      `  async headers() {`,
      `    return [`,
      `      {`,
      `        source: '/:path*',`,
      `        headers: [`,
      `          { key: 'X-Content-Type-Options', value: 'nosniff' },`,
      `          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },`,
      `        ],`,
      `      },`,
      `    ]`,
      `  },`,
      `}`,
      ``,
      `export default nextConfig`,
      '',
    ].join('\n'),
    sha: undefined,
    description:
      'Configure iframe-safe X-Content-Type-Options: nosniff and Referrer-Policy: strict-origin-when-cross-origin in Next.js config.',
  }
}

function buildExpressHeaderPatch(
  cleanLocation: string,
  files?: readonly RepoFileEntry[]
): FixPrFilePatch {
  const candidatePath =
    cleanLocation && /\.(ts|js|mjs)$/.test(cleanLocation)
      ? cleanLocation
      : 'src/middleware/security-headers.ts'
  const existingTarget = findRepoFile(files, candidatePath)
  const defaultExists = Boolean(
    findRepoFile(files, 'src/middleware/security-headers.ts')?.content.trim()
  )
  const serverPath =
    existingTarget && existingTarget.content.trim().length > 0
      ? defaultExists
        ? 'src/middleware/gotchaslop-security-headers.ts'
        : 'src/middleware/security-headers.ts'
      : candidatePath

  return {
    path: serverPath,
    mode: 'upsert',
    content: [
      `import type { NextFunction, Request, Response } from 'express'`,
      '',
      `export function safeSecurityHeaders(_req: Request, res: Response, next: NextFunction): void {`,
      `  res.setHeader('X-Content-Type-Options', 'nosniff')`,
      `  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin')`,
      `  next()`,
      `}`,
      '',
    ].join('\n'),
    sha: undefined,
    description:
      'Add iframe-safe Express security headers middleware setting nosniff and Referrer-Policy without X-Frame-Options: DENY.',
  }
}

export function buildSafeSecurityHeaderPatches(params: {
  location: string
  framework: AppFrameworkStack
  files?: readonly RepoFileEntry[]
}): FixPrFilePatch[] {
  const cleanLocation = isUrlLike(params.location) ? '' : params.location

  if (cleanLocation === 'vercel.json' || findRepoFile(params.files, 'vercel.json')) {
    const patch = buildVercelHeaderPatch(findRepoFile(params.files, 'vercel.json')?.content)
    return patch ? [patch] : []
  }

  if (params.framework === 'nextjs' || cleanLocation.startsWith('next.config')) {
    return [buildNextJsHeaderPatch(params.files)]
  }

  if (params.framework === 'express') {
    return [buildExpressHeaderPatch(cleanLocation, params.files)]
  }

  const fallbackPatch = buildVercelHeaderPatch()
  return fallbackPatch ? [fallbackPatch] : []
}
