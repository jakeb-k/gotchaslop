import type { AppFrameworkStack, RepoFileEntry } from '../../repo-analyzer/types.js'
import type { BuilderPlatformTarget } from '../types.js'
import type { FixPrFilePatch } from './types.js'

const TRACKED_ENV_PATH_RE = /^(?:.*\/)?\.env(?:\.(?!example$|sample$|template$)[^/]+)?$/i
const GOOGLE_FONT_LINK_RE =
  /[ \t]*<link[^>]*href=["'][^"']*fonts\.googleapis\.com[^"']*["'][^>]*>\s*\r?\n?/gi

function findRepoFile(files: readonly RepoFileEntry[] | undefined, path: string): RepoFileEntry | undefined {
  return files?.find((f) => f.path === path)
}

function isUrlLike(location: string): boolean {
  return /^https?:\/\//i.test(location.trim())
}

function mergeGitignoreContent(existing: string): string {
  const rawLines = existing.split(/\r?\n/).map((line) => line.trimEnd())
  const base = rawLines.filter((line, idx) => !(idx === rawLines.length - 1 && line === ''))

  const hasEnv = base.some((line) => line.trim() === '.env')
  const hasEnvStar = base.some((line) => line.trim() === '.env.*')
  const lastEnvStarIdx = base.reduce(
    (acc, line, idx) => (line.trim() === '.env.*' ? idx : acc),
    -1
  )
  const lastExampleIdx = base.reduce(
    (acc, line, idx) => (line.trim() === '!.env.example' ? idx : acc),
    -1
  )

  const exampleAlreadyAfterEnvStar =
    hasEnvStar && lastExampleIdx > lastEnvStarIdx

  const filtered = exampleAlreadyAfterEnvStar
    ? base
    : base.filter((line) => line.trim() !== '!.env.example')

  const additions: string[] = []
  if (!hasEnv) additions.push('.env')
  if (!hasEnvStar) additions.push('.env.*')
  if (!exampleAlreadyAfterEnvStar) additions.push('!.env.example')

  return [...filtered, ...additions, ''].join('\n')
}

export function buildEnvCleanupPatches(
  ruleId: string,
  location: string,
  files?: readonly RepoFileEntry[]
): FixPrFilePatch[] {
  const patches: FixPrFilePatch[] = []

  if (ruleId === 'repo-tracked-env-secrets') {
    const trackedPaths = new Set<string>()
    if (TRACKED_ENV_PATH_RE.test(location)) trackedPaths.add(location)
    for (const file of files ?? []) {
      if (TRACKED_ENV_PATH_RE.test(file.path)) trackedPaths.add(file.path)
    }
    if (trackedPaths.size === 0) trackedPaths.add('.env')

    for (const envPath of trackedPaths) {
      patches.push({
        path: envPath,
        mode: 'delete',
        content: null,
        sha: null,
        description: `Remove tracked ${envPath} from the git tree (sha: null deletion).`,
      })
    }
  }

  const existingGitignore = findRepoFile(files, '.gitignore')?.content ?? ''
  patches.push({
    path: '.gitignore',
    mode: 'upsert',
    content: mergeGitignoreContent(existingGitignore),
    sha: undefined,
    description: 'Ignore .env and .env.* in .gitignore while preserving !.env.example.',
  })

  return patches
}

const GOOGLE_FONT_CSS_IMPORT_RE =
  /@import\s+(?:url\()?['"]?https?:\/\/fonts\.googleapis\.com[^'")\n]+['"]?\)?;?\s*/gi

function stripGoogleFontsReferences(source: string): string {
  return source.replace(GOOGLE_FONT_LINK_RE, '').replace(GOOGLE_FONT_CSS_IMPORT_RE, '')
}

function buildStripFlaggedFontFilePatch(
  cleanLocation: string,
  alreadyPatchedPath: string | null,
  files?: readonly RepoFileEntry[]
): FixPrFilePatch | null {
  if (!cleanLocation || cleanLocation === alreadyPatchedPath) return null
  const existing = findRepoFile(files, cleanLocation)?.content
  if (existing === undefined) return null
  const stripped = stripGoogleFontsReferences(existing)
  if (stripped === existing) return null
  return {
    path: cleanLocation,
    mode: 'upsert',
    content: stripped,
    sha: undefined,
    description: `Remove external fonts.googleapis.com reference from ${cleanLocation}.`,
  }
}

function splitUseClientDirective(source: string): { directiveLine: string | null; body: string } {
  const match = /^(['"]use client['"];?)\s*\r?\n?/.exec(source)
  if (!match) return { directiveLine: null, body: source }
  return {
    directiveLine: match[1] ?? null,
    body: source.slice(match[0].length).trimStart(),
  }
}

function buildNextJsFontPatches(
  location: string,
  files?: readonly RepoFileEntry[]
): FixPrFilePatch[] {
  const cleanLocation = isUrlLike(location) ? '' : location
  const isLayoutLoc = cleanLocation.endsWith('.tsx') || cleanLocation.endsWith('.jsx')
  const layoutPath = isLayoutLoc
    ? cleanLocation
    : findRepoFile(files, 'app/layout.tsx')?.path ?? 'app/layout.tsx'
  const existing = findRepoFile(files, layoutPath)?.content ?? ''
  const stripped = stripGoogleFontsReferences(existing).trim()
  const { directiveLine, body } = splitUseClientDirective(stripped)

  const defaultBody = [
    `export default function RootLayout({ children }: { children: React.ReactNode }) {`,
    `  return (`,
    `    <html lang="en" className={inter.className}>`,
    `      <body>{children}</body>`,
    `    </html>`,
    `  )`,
    `}`,
  ].join('\n')

  const content = stripped.includes('next/font')
    ? `${stripped}\n`
    : [
        ...(directiveLine ? [directiveLine, ''] : []),
        `import { Inter } from 'next/font/google'`,
        '',
        `const inter = Inter({ subsets: ['latin'] })`,
        '',
        body || defaultBody,
        '',
      ].join('\n')

  const patches: FixPrFilePatch[] = [
    {
      path: layoutPath,
      mode: 'upsert',
      content,
      sha: undefined,
      description: `Switch ${layoutPath} to self-hosted next/font/google instead of external fonts.googleapis.com.`,
    },
  ]
  const extraStrip = buildStripFlaggedFontFilePatch(cleanLocation, layoutPath, files)
  if (extraStrip) patches.push(extraStrip)
  return patches
}

function buildFontsourcePatches(
  location: string,
  files?: readonly RepoFileEntry[]
): FixPrFilePatch[] {
  const patches: FixPrFilePatch[] = []
  const cleanLocation = isUrlLike(location) ? '' : location
  const flaggedPath = cleanLocation || 'index.html'
  const existingFlagged = findRepoFile(files, flaggedPath)?.content

  if (existingFlagged !== undefined) {
    const stripped = stripGoogleFontsReferences(existingFlagged)
    if (stripped !== existingFlagged) {
      patches.push({
        path: flaggedPath,
        mode: 'upsert',
        content: stripped,
        sha: undefined,
        description: `Remove external fonts.googleapis.com stylesheet link from ${flaggedPath}.`,
      })
    }
  }

  const existingEntryFile =
    findRepoFile(files, 'src/main.tsx') ?? findRepoFile(files, 'src/main.ts')
  const fontImport = `import '@fontsource/inter/400.css'`

  if (existingEntryFile !== undefined) {
    const existingEntry = existingEntryFile.content
    const updatedEntry = existingEntry.includes('@fontsource/')
      ? existingEntry
      : `${fontImport}\n${existingEntry}`.trimEnd() + '\n'

    patches.push({
      path: existingEntryFile.path,
      mode: 'upsert',
      content: updatedEntry,
      sha: undefined,
      description: `Import self-hosted @fontsource/inter CSS locally in ${existingEntryFile.path}.`,
    })
  } else {
    patches.push({
      path: 'src/gotchaslop-fonts.ts',
      mode: 'upsert',
      content: [
        `// Import this module from your app entry file (e.g. src/main.tsx or src/main.ts).`,
        fontImport,
        '',
      ].join('\n'),
      sha: undefined,
      description:
        'Add non-destructive self-hosted @fontsource/inter CSS helper module in src/gotchaslop-fonts.ts.',
    })
  }

  return patches
}

export function buildFontSelfHostPatches(params: {
  location: string
  framework: AppFrameworkStack
  platform: BuilderPlatformTarget
  files?: readonly RepoFileEntry[]
}): FixPrFilePatch[] {
  const isNext = params.framework === 'nextjs' || params.platform === 'v0'
  if (isNext) {
    return buildNextJsFontPatches(params.location, params.files)
  }
  return buildFontsourcePatches(params.location, params.files)
}

export { buildSafeSecurityHeaderPatches } from './patch-builders-headers.js'
