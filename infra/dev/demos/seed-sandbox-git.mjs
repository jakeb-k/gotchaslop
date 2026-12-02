#!/usr/bin/env node
/**
 * Disposable sandbox Git repository seed script for GotchaSlop (C02 / K02).
 *
 * Initializes an isolated bare Git repository (`vibe-saas-broken.git`) seeded
 * from `demos/vibe-saas-broken/` including a tracked synthetic `.env` file,
 * SQL migration without RLS, and the flawed Stripe webhook handler.
 *
 * Safety invariants:
 * - Refuses to write inside `jakeb-k/gotchaslop`'s own `.git` directory or repo root.
 * - Refuses to push to `github.com` or any non-local remote host.
 */

import { execFileSync } from 'node:child_process'
import { cpSync, existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..')
const DEMO_SOURCE_DIR = path.join(REPO_ROOT, 'demos', 'vibe-saas-broken')

const IGNORED_COPY_ENTRIES = new Set(['node_modules', 'dist', '.git', '.env'])
const ALLOWED_LOCAL_REMOTE_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]', 'local-git'])

function isPathInside(parentPath, candidatePath) {
  const rel = path.relative(path.resolve(parentPath), path.resolve(candidatePath))
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel))
}

export function assertSafeOutDir(outDir) {
  const resolvedOut = path.resolve(outDir)
  const repoGitDir = path.join(REPO_ROOT, '.git')

  if (isPathInside(repoGitDir, resolvedOut)) {
    throw new Error(
      `Refusing to seed sandbox Git repo inside GotchaSlop's own .git directory: ${resolvedOut}`
    )
  }

  if (resolvedOut === path.resolve(REPO_ROOT)) {
    throw new Error(
      `Refusing to seed sandbox Git repo directly into the GotchaSlop repository root: ${resolvedOut}`
    )
  }
}

export function assertSafeRemoteUrl(remoteUrl) {
  let parsed
  try {
    parsed = new URL(remoteUrl)
  } catch {
    throw new Error(`Invalid --remote URL: ${remoteUrl}`)
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Refusing non-HTTP(S) remote URL for sandbox Git push: ${remoteUrl}`)
  }

  const host = parsed.hostname.toLowerCase()
  if (
    host === 'github.com' ||
    host.endsWith('.github.com') ||
    !ALLOWED_LOCAL_REMOTE_HOSTS.has(host)
  ) {
    throw new Error(
      `Refusing to push disposable sandbox fixture to non-local remote host "${host}". ` +
        `Allowed local hosts: ${Array.from(ALLOWED_LOCAL_REMOTE_HOSTS).join(', ')}`
    )
  }
}

function runGit(args, cwd) {
  const cleanEnv = { ...process.env }
  delete cleanEnv.GIT_DIR
  delete cleanEnv.GIT_WORK_TREE
  delete cleanEnv.GIT_INDEX_FILE
  delete cleanEnv.GIT_COMMON_DIR

  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      ...cleanEnv,
      GIT_AUTHOR_NAME: 'GotchaSlop Sandbox',
      GIT_AUTHOR_EMAIL: 'sandbox@example.invalid',
      GIT_COMMITTER_NAME: 'GotchaSlop Sandbox',
      GIT_COMMITTER_EMAIL: 'sandbox@example.invalid',
    },
  })
}

export function seedSandboxGitRepo(options = {}) {
  const outDir = path.resolve(
    options.outDir ?? path.join(os.tmpdir(), 'gotchaslop-sandbox-git')
  )
  const remoteUrl = options.remoteUrl ?? null
  const force = options.force ?? true

  assertSafeOutDir(outDir)
  if (remoteUrl) {
    assertSafeRemoteUrl(remoteUrl)
  }

  if (!existsSync(DEMO_SOURCE_DIR)) {
    throw new Error(`Demo source directory not found: ${DEMO_SOURCE_DIR}`)
  }

  const envFixturePath = path.join(DEMO_SOURCE_DIR, 'env.fixture')
  if (!existsSync(envFixturePath)) {
    throw new Error(`Expected synthetic env fixture file at ${envFixturePath}`)
  }

  mkdirSync(outDir, { recursive: true })
  const bareRepoDir = path.join(outDir, 'vibe-saas-broken.git')

  if (existsSync(bareRepoDir)) {
    if (!force) {
      throw new Error(`Target bare repo already exists: ${bareRepoDir} (pass --force to overwrite)`)
    }
    rmSync(bareRepoDir, { recursive: true, force: true })
  }

  const workDir = mkdtempSync(path.join(os.tmpdir(), 'gotchaslop-seed-work-'))

  try {
    cpSync(DEMO_SOURCE_DIR, workDir, {
      recursive: true,
      filter: (src) => {
        const base = path.basename(src)
        return !IGNORED_COPY_ENTRIES.has(base)
      },
    })

    // Seed tracked `.env` with strictly synthetic values inside the disposable sandbox repo.
    cpSync(envFixturePath, path.join(workDir, '.env'))

    runGit(['init', '-b', 'main'], workDir)
    runGit(['config', 'user.name', 'GotchaSlop Sandbox'], workDir)
    runGit(['config', 'user.email', 'sandbox@example.invalid'], workDir)
    runGit(['add', '-A'], workDir)
    runGit(['add', '-f', '.env'], workDir)
    runGit(['commit', '-m', 'Seed synthetic vibe-saas-broken sandbox fixture'], workDir)

    runGit(['clone', '--bare', workDir, bareRepoDir], outDir)

    if (remoteUrl) {
      runGit(['remote', 'add', 'sandbox-remote', remoteUrl], workDir)
      runGit(['push', '--force', 'sandbox-remote', 'main:main'], workDir)
    }

    return {
      bareRepoDir,
      remoteUrl,
      branch: 'main',
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true })
  }
}

function parseCliArgs(argv) {
  const result = {
    outDir: undefined,
    remoteUrl: null,
    force: true,
  }

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === '--out') {
      const value = argv[i + 1]
      if (!value) {
        throw new Error('Missing value for --out')
      }
      result.outDir = value
      i += 1
    } else if (arg === '--remote') {
      const value = argv[i + 1]
      if (!value) {
        throw new Error('Missing value for --remote')
      }
      result.remoteUrl = value
      i += 1
    } else if (arg === '--no-force') {
      result.force = false
    } else if (arg === '--force') {
      result.force = true
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        'Usage: node infra/dev/demos/seed-sandbox-git.mjs [--out <dir>] [--remote <http://localhost:8088/vibe-saas-broken.git>] [--no-force]'
      )
      process.exit(0)
    } else {
      throw new Error(`Unknown argument: ${arg}`)
    }
  }

  return result
}

const isDirectExecution =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename)

if (isDirectExecution) {
  const cliArgs = parseCliArgs(process.argv.slice(2))
  const seeded = seedSandboxGitRepo(cliArgs)
  console.log(
    JSON.stringify(
      {
        status: 'seeded',
        bareRepoDir: seeded.bareRepoDir,
        branch: seeded.branch,
        pushedRemote: seeded.remoteUrl,
      },
      null,
      2
    )
  )
}
