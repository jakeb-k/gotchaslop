import { execFileSync } from 'node:child_process'
import { existsSync, lstatSync, readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'
import type { RepoFileEntry } from './types.js'

const MAX_FILE_BYTES = 512 * 1024
const IGNORED_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'coverage'])
const BINARY_EXTENSIONS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.woff',
  '.woff2',
  '.ttf',
  '.eot',
  '.zip',
  '.gz',
  '.tar',
  '.pdf',
  '.lock',
])

export function normalizeRepoPath(rawPath: string): string {
  return rawPath.replaceAll('\\', '/').replace(/^\.\//, '').replace(/^\/+/, '')
}

export function normalizeRepoFiles(files: readonly RepoFileEntry[]): RepoFileEntry[] {
  const byPath = new Map<string, string>()
  for (const entry of files) {
    const normalizedPath = normalizeRepoPath(entry.path)
    if (!normalizedPath) continue
    byPath.set(normalizedPath, entry.content)
  }
  return Array.from(byPath.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([filePath, content]) => ({ path: filePath, content }))
}

function shouldSkipRepoPath(relPath: string): boolean {
  const normalized = normalizeRepoPath(relPath)
  if (!normalized) return true
  const segments = normalized.split('/')
  if (segments.some((segment) => IGNORED_DIRS.has(segment))) {
    return true
  }
  const ext = path.posix.extname(normalized).toLowerCase()
  return BINARY_EXTENSIONS.has(ext)
}

function isBareGitRepo(resolvedPath: string): boolean {
  return (
    existsSync(path.join(resolvedPath, 'HEAD')) &&
    existsSync(path.join(resolvedPath, 'objects')) &&
    existsSync(path.join(resolvedPath, 'refs'))
  )
}

function buildSanitizedGitEnv(): NodeJS.ProcessEnv {
  const cleanEnv = { ...process.env }
  delete cleanEnv.GIT_DIR
  delete cleanEnv.GIT_WORK_TREE
  delete cleanEnv.GIT_INDEX_FILE
  delete cleanEnv.GIT_COMMON_DIR
  return cleanEnv
}

function loadFromBareGitRepo(resolvedPath: string): RepoFileEntry[] {
  const env = buildSanitizedGitEnv()
  const listRaw = execFileSync(
    'git',
    ['-C', resolvedPath, 'ls-tree', '-r', '-z', '--name-only', 'HEAD'],
    { encoding: 'utf8', env, stdio: ['ignore', 'pipe', 'pipe'] }
  )
  const paths = listRaw
    .split('\0')
    .map((item) => normalizeRepoPath(item))
    .filter((item) => item.length > 0 && !shouldSkipRepoPath(item))
    .sort((a, b) => a.localeCompare(b))

  const entries: RepoFileEntry[] = []
  for (const filePath of paths) {
    const blobBuffer = execFileSync('git', ['-C', resolvedPath, 'cat-file', 'blob', `HEAD:${filePath}`], {
      env,
      maxBuffer: MAX_FILE_BYTES + 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    if (blobBuffer.byteLength <= MAX_FILE_BYTES && !blobBuffer.includes(0)) {
      entries.push({ path: filePath, content: blobBuffer.toString('utf8') })
    }
  }
  return entries
}

function collectWorkingTreeFiles(rootDir: string, currentDir: string, out: RepoFileEntry[]): void {
  const names = readdirSync(currentDir).sort((a, b) => a.localeCompare(b))
  for (const name of names) {
    const fullPath = path.join(currentDir, name)
    const relPath = normalizeRepoPath(path.relative(rootDir, fullPath))
    if (shouldSkipRepoPath(relPath)) continue
    const stat = lstatSync(fullPath)
    if (stat.isSymbolicLink()) continue
    if (stat.isDirectory()) {
      collectWorkingTreeFiles(rootDir, fullPath, out)
      continue
    }
    if (!stat.isFile() || stat.size > MAX_FILE_BYTES) continue
    const raw = readFileSync(fullPath)
    if (!raw.includes(0)) {
      out.push({ path: relPath, content: raw.toString('utf8') })
    }
  }
}

/**
 * Safely reads a local working tree or bare Git fixture into memory without
 * executing repository code, Git hooks, or package installations.
 */
export function loadRepoFilesFromPath(repoPath: string): RepoFileEntry[] {
  const resolved = path.resolve(repoPath)
  if (!existsSync(resolved)) {
    throw new Error(`Repository fixture path does not exist: ${resolved}`)
  }
  if (isBareGitRepo(resolved)) {
    return loadFromBareGitRepo(resolved)
  }
  const collected: RepoFileEntry[] = []
  collectWorkingTreeFiles(resolved, resolved, collected)
  return normalizeRepoFiles(collected)
}
