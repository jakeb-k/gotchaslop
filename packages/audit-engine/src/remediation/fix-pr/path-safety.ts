import { isIP } from 'node:net'

const WINDOWS_DRIVE_RE = /^[a-zA-Z]:/
const WORKFLOWS_PATH_RE = /^\.github\/workflows(?:\/|$)/i
const BANNED_GIT_REF_SYMBOL_RE = /[\s~^:?*[\\]/
const GIT_SHA_RE = /^[0-9a-f]{40,64}$/i

export interface SafeGitHubApiBaseUrlOptions {
  allowInsecureLocalhostForTests?: boolean
}

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code <= 0x1f || code === 0x7f) return true
  }
  return false
}

const NON_PUBLIC_IPV4_CHECKS: ReadonlyArray<(a: number, b: number, c: number) => boolean> = [
  (a) => a === 0 || a === 10 || a === 127 || a >= 224,
  (a, b) => a === 100 && b >= 64 && b <= 127,
  (a, b) => a === 169 && b === 254,
  (a, b) => a === 172 && b >= 16 && b <= 31,
  (a, b) => a === 192 && b === 168,
  (a, b, c) => a === 192 && b === 0 && (c === 0 || c === 2),
  (a, b) => a === 198 && (b === 18 || b === 19),
]

function isNonPublicIpv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number(p))
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) {
    return true
  }
  const [a, b, c] = parts
  if (a === undefined || b === undefined || c === undefined) return true
  return NON_PUBLIC_IPV4_CHECKS.some((check) => check(a, b, c))
}

function isNonPublicIpv6(rawHost: string): boolean {
  const host = rawHost.toLowerCase().replace(/^\[|\]$/g, '')
  if (host === '::' || host === '::1') return true
  if (host.startsWith('fc') || host.startsWith('fd') || host.startsWith('ff')) return true
  if (/^fe[89ab]/.test(host)) return true
  if (host.startsWith('::ffff:')) {
    const mapped = host.slice('::ffff:'.length)
    return isIP(mapped) === 4 ? isNonPublicIpv4(mapped) : true
  }
  return false
}

function isLocalhostHost(hostname: string): boolean {
  const lower = hostname.toLowerCase()
  return lower === 'localhost' || lower === '127.0.0.1'
}

function hasUnsafePathPrefixOrChars(rawPath: string): boolean {
  return (
    rawPath.length === 0 ||
    rawPath.trim().length === 0 ||
    hasControlChars(rawPath) ||
    rawPath.startsWith('/') ||
    rawPath.includes('\\') ||
    WINDOWS_DRIVE_RE.test(rawPath) ||
    WORKFLOWS_PATH_RE.test(rawPath)
  )
}

/**
 * Validates that a file path is strictly repository-relative, free of traversal
 * or Windows drive prefixes, and never targets `.github/workflows`.
 */
export function isSafeRepoRelativePath(rawPath: string): boolean {
  if (typeof rawPath !== 'string' || hasUnsafePathPrefixOrChars(rawPath)) {
    return false
  }
  return rawPath.split('/').every((segment) => segment.length > 0 && segment !== '.' && segment !== '..')
}

export function assertSafeRepoRelativePath(rawPath: string, context = 'repo_path'): string {
  if (!isSafeRepoRelativePath(rawPath)) {
    throw new Error(`Unsafe repository-relative path rejected in ${context}`)
  }
  return rawPath
}

function hasInvalidGitRefSyntax(ref: string): boolean {
  return (
    ref.length === 0 ||
    ref.length > 255 ||
    hasControlChars(ref) ||
    BANNED_GIT_REF_SYMBOL_RE.test(ref) ||
    ref === '.' ||
    ref.startsWith('/') ||
    ref.endsWith('/') ||
    ref.endsWith('.') ||
    ref.endsWith('.lock') ||
    ref.includes('//') ||
    ref.includes('..') ||
    ref.includes('@{')
  )
}

function isSafeGitRefSegment(segment: string): boolean {
  return (
    segment.length > 0 &&
    segment !== '.' &&
    segment !== '..' &&
    !segment.startsWith('.') &&
    !segment.endsWith('.lock')
  )
}

/**
 * Validates a git branch / ref name against git-check-ref-format restrictions.
 */
export function isSafeGitRef(ref: string): boolean {
  if (typeof ref !== 'string' || hasInvalidGitRefSyntax(ref)) {
    return false
  }
  return ref.split('/').every(isSafeGitRefSegment)
}

export function assertSafeGitRef(ref: string, context = 'git_ref'): string {
  if (!isSafeGitRef(ref)) {
    throw new Error(`Invalid git ref rejected in ${context}`)
  }
  return ref
}

/**
 * Validates a single GitHub REST API URL path segment (`owner`, `repo`,
 * `installationId`, `operatorLogin`) against traversal and injection characters.
 */
export function isSafeGitHubPathSegment(segment: string): boolean {
  if (typeof segment !== 'string' || segment.length === 0 || segment.length > 120) return false
  if (segment === '.' || segment === '..') return false
  if (hasControlChars(segment) || /\s/.test(segment)) return false
  return !segment.includes('/') && !segment.includes('\\')
}

export function assertSafeGitHubPathSegment(segment: string, label: string): string {
  if (!isSafeGitHubPathSegment(segment)) {
    throw new Error(`Invalid GitHub path segment rejected for ${label}`)
  }
  return segment
}

/**
 * Validates a GitHub commit SHA (40-64 hex chars).
 */
export function isValidGitCommitSha(sha: string): boolean {
  return typeof sha === 'string' && GIT_SHA_RE.test(sha)
}

/**
 * Encodes a validated git branch name segment-by-segment so slash-delimited
 * branch names like `release/v1` remain intact in GitHub REST ref URLs.
 */
export function encodeGitRefPath(branch: string): string {
  assertSafeGitRef(branch, 'encodeGitRefPath')
  return branch
    .split('/')
    .map((segment) => encodeURIComponent(segment))
    .join('/')
}

function assertPublicHttpsHost(hostname: string): void {
  const isInternalName =
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal')
  if (isInternalName) {
    throw new Error('GitHub API base URL must not target local or internal hosts')
  }

  const unbracketed = hostname.replace(/^\[|\]$/g, '')
  const ipVersion = isIP(unbracketed)
  if (ipVersion === 4 && isNonPublicIpv4(unbracketed)) {
    throw new Error('GitHub API base URL must not target non-public IPv4 addresses')
  }
  if (ipVersion === 6 && isNonPublicIpv6(unbracketed)) {
    throw new Error('GitHub API base URL must not target non-public IPv6 addresses')
  }
}

/**
 * Validates a GitHub REST API base URL against SSRF, credential embedding,
 * query/hash injection, and non-public IP literals.
 */
export function assertSafeGitHubApiBaseUrl(
  rawUrl: string,
  options: SafeGitHubApiBaseUrlOptions = {}
): string {
  let parsed: URL
  try {
    parsed = new URL(rawUrl)
  } catch {
    throw new Error('Invalid GitHub API base URL')
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new Error('GitHub API base URL must not contain credentials')
  }
  if (parsed.search !== '' || parsed.hash !== '') {
    throw new Error('GitHub API base URL must not contain query or hash components')
  }

  const hostname = parsed.hostname.toLowerCase()
  const allowTestHttp =
    options.allowInsecureLocalhostForTests === true && process.env.NODE_ENV !== 'production'

  if (parsed.protocol === 'http:') {
    if (!allowTestHttp || !isLocalhostHost(hostname)) {
      throw new Error('GitHub API base URL must use https')
    }
    return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`
  }

  if (parsed.protocol !== 'https:') {
    throw new Error('GitHub API base URL must use https')
  }

  assertPublicHttpsHost(hostname)
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`
}
