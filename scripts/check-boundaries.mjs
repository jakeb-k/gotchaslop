#!/usr/bin/env node
/**
 * K01 import & dependency boundary guard for GotchaSlop.
 *
 * Enforces:
 * 1. packages/audit-engine/ (source + package.json) has ZERO @adonisjs/* or DB
 *    (pg, knex, better-sqlite3, sqlite3, mysql*) imports or dependencies.
 * 2. packages/audit-engine/src/redactor/ has ZERO playwright* imports.
 * 3. apps/web/app/controllers/ and apps/web/inertia/ have ZERO playwright* imports.
 */

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)
const repoRoot = path.resolve(__dirname, '..')

const SOURCE_EXTENSIONS = new Set(['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'])
const IGNORED_DIRS = new Set(['node_modules', 'dist', 'build', '.adonisjs', 'coverage'])

const FORBIDDEN_ENGINE_SPECIFIERS = [
  /^@adonisjs(\/|$)/,
  /^pg(\/|$)/,
  /^knex(\/|$)/,
  /^better-sqlite3(\/|$)/,
  /^sqlite3(\/|$)/,
  /^mysql/,
]

const FORBIDDEN_PLAYWRIGHT_SPECIFIERS = [/^playwright/, /^@playwright(\/|$)/]

/**
 * Recursively collect source files under a directory.
 * @param {string} dir
 * @returns {string[]}
 */
function collectFiles(dir) {
  if (!existsSync(dir)) return []
  const results = []
  for (const entry of readdirSync(dir)) {
    if (IGNORED_DIRS.has(entry)) continue
    const fullPath = path.join(dir, entry)
    const stat = statSync(fullPath)
    if (stat.isDirectory()) {
      results.push(...collectFiles(fullPath))
    } else if (SOURCE_EXTENSIONS.has(path.extname(entry))) {
      results.push(fullPath)
    }
  }
  return results
}

/**
 * Strip JS/TS comments while preserving newline offsets so line numbers stay accurate.
 * @param {string} source
 * @returns {string}
 */
function stripCommentsPreservingLines(source) {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, (block) => block.replace(/[^\r\n]/g, ' '))
    .replace(/(^|[^:\\])\/\/[^\r\n]*/g, (line, prefix) => `${prefix}${' '.repeat(line.length - prefix.length)}`)
}

/**
 * Extract module specifiers from single- and multi-line static imports, exports,
 * dynamic imports, and require() calls.
 * @param {string} source
 * @returns {Array<{ specifier: string, line: number }>}
 */
function extractSpecifiers(source) {
  const cleaned = stripCommentsPreservingLines(source)
  const matches = []
  const patterns = [
    /\b(?:import|export)\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?['"]([^'"]+)['"]/g,
    /\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g,
    /\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)/g,
  ]

  for (const pattern of patterns) {
    pattern.lastIndex = 0
    let match
    while ((match = pattern.exec(cleaned)) !== null) {
      const line = cleaned.slice(0, match.index).split(/\r?\n/).length
      matches.push({ specifier: match[1], line })
    }
  }

  return matches
}

/**
 * @param {string} specifier
 * @param {RegExp[]} patterns
 */
function isForbidden(specifier, patterns) {
  return patterns.some((re) => re.test(specifier))
}

const violations = []

function checkDirectory(relDir, forbiddenPatterns, ruleName) {
  const absDir = path.join(repoRoot, relDir)
  const files = collectFiles(absDir)
  for (const filePath of files) {
    const content = readFileSync(filePath, 'utf8')
    for (const { specifier, line } of extractSpecifiers(content)) {
      if (isForbidden(specifier, forbiddenPatterns)) {
        const relFile = path.relative(repoRoot, filePath).replaceAll('\\', '/')
        violations.push(`[${ruleName}] ${relFile}:${line} imports forbidden module "${specifier}"`)
      }
    }
  }
}

function checkPackageJson(relPath, forbiddenPatterns, ruleName) {
  const absPath = path.join(repoRoot, relPath)
  if (!existsSync(absPath)) {
    violations.push(`[${ruleName}] Missing required manifest: ${relPath}`)
    return
  }
  const pkg = JSON.parse(readFileSync(absPath, 'utf8'))
  const sections = ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']
  for (const section of sections) {
    const deps = pkg[section]
    if (!deps || typeof deps !== 'object') continue
    for (const depName of Object.keys(deps)) {
      if (isForbidden(depName, forbiddenPatterns)) {
        violations.push(
          `[${ruleName}] ${relPath} (${section}) declares forbidden dependency "${depName}"`
        )
      }
    }
  }
}

// 1. packages/audit-engine must have ZERO @adonisjs/* or DB imports/deps
checkPackageJson('packages/audit-engine/package.json', FORBIDDEN_ENGINE_SPECIFIERS, 'K01-engine-pkg')
checkDirectory('packages/audit-engine', FORBIDDEN_ENGINE_SPECIFIERS, 'K01-engine-src')

// 2. packages/audit-engine/src/redactor must have ZERO playwright* imports
checkDirectory(
  'packages/audit-engine/src/redactor',
  FORBIDDEN_PLAYWRIGHT_SPECIFIERS,
  'K01-redactor-no-playwright'
)

// 3. apps/web HTTP controllers (top-level and feature modules) and Inertia UI must have ZERO playwright* imports
checkDirectory(
  'apps/web/app/controllers',
  FORBIDDEN_PLAYWRIGHT_SPECIFIERS,
  'K01-web-controllers-no-playwright'
)
for (const featureDir of ['auth', 'targets', 'scans', 'github', 'dispositions', 'remediations', 'billing']) {
  checkDirectory(
    `apps/web/app/${featureDir}/controllers`,
    FORBIDDEN_PLAYWRIGHT_SPECIFIERS,
    'K01-web-controllers-no-playwright'
  )
}
checkDirectory(
  'apps/web/inertia',
  FORBIDDEN_PLAYWRIGHT_SPECIFIERS,
  'K01-web-inertia-no-playwright'
)

/**
 * Resolve a relative specifier to an existing source file in the same workspace.
 * @param {string} fromFile
 * @param {string} specifier
 * @returns {string | null}
 */
function resolveRelativeSource(fromFile, specifier) {
  if (!specifier.startsWith('.')) return null
  const baseDir = path.dirname(fromFile)
  const rawTarget = path.resolve(baseDir, specifier)
  const stripped = rawTarget.replace(/\.(?:js|mjs|cjs|ts|tsx|mts|cts)$/, '')
  const candidates = [
    rawTarget,
    `${stripped}.ts`,
    `${stripped}.tsx`,
    `${stripped}.mts`,
    `${stripped}.js`,
    `${stripped}.mjs`,
    path.join(rawTarget, 'index.ts'),
    path.join(rawTarget, 'index.tsx'),
    path.join(rawTarget, 'index.js'),
  ]
  for (const candidate of candidates) {
    if (existsSync(candidate) && statSync(candidate).isFile()) {
      return candidate
    }
  }
  return null
}

/**
 * Detect circular relative imports inside a directory (SOLID / dependency-direction guard).
 * @param {string} relDir
 * @param {string} ruleName
 */
function checkCircularDependencies(relDir, ruleName) {
  const absDir = path.join(repoRoot, relDir)
  const files = collectFiles(absDir)
  const graph = new Map()

  for (const filePath of files) {
    const content = readFileSync(filePath, 'utf8')
    const deps = []
    for (const { specifier } of extractSpecifiers(content)) {
      const resolved = resolveRelativeSource(filePath, specifier)
      if (resolved) deps.push(resolved)
    }
    graph.set(filePath, deps)
  }

  const state = new Map() // 0/undefined = unvisited, 1 = visiting, 2 = visited
  const stack = []
  const reportedCycles = new Set()

  function dfs(node) {
    state.set(node, 1)
    stack.push(node)

    for (const next of graph.get(node) ?? []) {
      const nextState = state.get(next) ?? 0
      if (nextState === 1) {
        const cycleStart = stack.indexOf(next)
        const cycleNodes = [...stack.slice(cycleStart), next].map((p) =>
          path.relative(repoRoot, p).replaceAll('\\', '/')
        )
        const cycleKey = cycleNodes.join(' -> ')
        if (!reportedCycles.has(cycleKey)) {
          reportedCycles.add(cycleKey)
          violations.push(`[${ruleName}] Circular dependency detected: ${cycleKey}`)
        }
      } else if (nextState === 0 && graph.has(next)) {
        dfs(next)
      }
    }

    stack.pop()
    state.set(node, 2)
  }

  for (const filePath of files) {
    if ((state.get(filePath) ?? 0) === 0) {
      dfs(filePath)
    }
  }
}

// 4. Zero circular relative imports in core domain & application layers
checkCircularDependencies('packages/audit-engine/src', 'K01-no-circular-deps')
checkCircularDependencies('apps/web/app', 'K01-no-circular-deps')

if (violations.length > 0) {
  console.error('K01 boundary check FAILED:\n')
  for (const violation of violations) {
    console.error(`  - ${violation}`)
  }
  process.exit(1)
}

console.log('K01 boundary check passed: all workspace import and dependency boundaries are clean.')
