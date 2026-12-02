import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import type { Page } from 'playwright-core'
import type { AxeFinding, AxeRunnerOptions, AxeViolationNode } from './types.js'

const require = createRequire(import.meta.url)
const DEFAULT_MAX_NODES_PER_RULE = 25

interface RawAxeNode {
  target?: unknown[]
  html?: string
  failureSummary?: string
}

interface RawAxeViolation {
  id: string
  impact?: string | null
  description: string
  help: string
  helpUrl: string
  tags?: string[]
  nodes?: RawAxeNode[]
}

interface RawAxeResults {
  violations?: RawAxeViolation[]
}

let cachedAxeSource: string | null = null

function getAxeSource(): string {
  if (cachedAxeSource === null) {
    const axePath = require.resolve('axe-core/axe.min.js')
    cachedAxeSource = readFileSync(axePath, 'utf8')
  }
  return cachedAxeSource
}

function normalizeNodes(
  rawNodes: readonly RawAxeNode[] | undefined,
  maxNodes: number
): AxeViolationNode[] {
  const mapped: AxeViolationNode[] = (rawNodes ?? []).map((node) => ({
    target: (node.target ?? []).map((segment) => String(segment)),
    html: node.html ?? '',
    ...(node.failureSummary ? { failureSummary: node.failureSummary } : {}),
  }))
  return mapped
    .sort((a, b) =>
      `${a.target.join(' ')}|${a.html}`.localeCompare(`${b.target.join(' ')}|${b.html}`)
    )
    .slice(0, maxNodes)
}

function normalizeViolations(
  violations: readonly RawAxeViolation[],
  maxNodesPerRule: number
): AxeFinding[] {
  return violations
    .map((v) => ({
      id: v.id,
      impact: v.impact ?? null,
      description: v.description,
      help: v.help,
      helpUrl: v.helpUrl,
      tags: [...(v.tags ?? [])].sort((a, b) => a.localeCompare(b)),
      nodes: normalizeNodes(v.nodes, maxNodesPerRule),
    }))
    .sort((a, b) => a.id.localeCompare(b.id))
}

async function injectAxeScript(page: Page): Promise<void> {
  const source = getAxeSource()
  try {
    await page.addScriptTag({ content: source })
  } catch {
    const cdp = await page.context().newCDPSession(page)
    try {
      await cdp.send('Page.setBypassCSP', { enabled: true })
      await page.addScriptTag({ content: source })
    } finally {
      await cdp.detach()
    }
  }
}

export async function runAxeOnPage(
  page: Page,
  options: AxeRunnerOptions = {}
): Promise<AxeFinding[]> {
  await injectAxeScript(page)

  const runTags = options.runTags
  const maxNodesPerRule = options.maxNodesPerRule ?? DEFAULT_MAX_NODES_PER_RULE

  const rawResults = await page.evaluate(async (tags?: string[]) => {
    const win = window as unknown as {
      axe?: {
        run: (
          context: Document,
          config?: { runOnly?: { type: 'tag'; values: string[] } }
        ) => Promise<RawAxeResults>
      }
    }
    if (!win.axe) {
      throw new Error('axe-core failed to initialize in page context')
    }
    const config = tags && tags.length > 0 ? { runOnly: { type: 'tag' as const, values: tags } } : undefined
    return await win.axe.run(document, config)
  }, runTags)

  return normalizeViolations(rawResults.violations ?? [], maxNodesPerRule)
}
