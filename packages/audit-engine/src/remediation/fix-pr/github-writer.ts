import {
  assertSafeGitHubApiBaseUrl,
  assertSafeGitHubPathSegment,
  assertSafeGitRef,
  assertSafeRepoRelativePath,
  encodeGitRefPath,
  isValidGitCommitSha,
} from './path-safety.js'
import type {
  CreatedFixPrResult,
  CreateFixPrInput,
  FixPrFilePatch,
  GitHubFixPrWriter,
  GitHubRestFixPrWriterConfig,
} from './types.js'

const DEFAULT_TIMEOUT_MS = 10_000

export type GitHubFixPrErrorCode =
  | 'github_pr_ref_failed'
  | 'github_pr_commit_failed'
  | 'github_pr_blob_failed'
  | 'github_pr_tree_failed'
  | 'github_pr_branch_failed'
  | 'github_pr_create_failed'
  | 'github_pr_empty_patches'

export class GitHubFixPrWriterError extends Error {
  readonly code: GitHubFixPrErrorCode
  readonly status: number | null

  constructor(code: GitHubFixPrErrorCode, status: number | null) {
    super(`GitHub Fix PR failed (${code}${status !== null ? `, HTTP ${status}` : ''})`)
    this.name = 'GitHubFixPrWriterError'
    this.code = code
    this.status = status
  }
}

interface GitTreeEntry {
  path: string
  mode: '100644'
  type: 'blob'
  sha: string | null
}

/**
 * GitHub REST API v3 Fix PR writer supporting Git Data API tree `sha: null`
 * file deletions, AbortSignal timeouts, and safe error mapping that never
 * leaks installation tokens or raw response bodies.
 */
export class GitHubRestFixPrWriter implements GitHubFixPrWriter {
  private readonly apiBaseUrl: string
  private readonly timeoutMs: number

  constructor(config: GitHubRestFixPrWriterConfig = {}) {
    this.apiBaseUrl = assertSafeGitHubApiBaseUrl(config.apiBaseUrl ?? 'https://api.github.com', {
      allowInsecureLocalhostForTests: config.allowInsecureLocalhostForTests,
    })
    this.timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS
  }

  private async requestJson<T>(params: {
    path: string
    method: 'GET' | 'POST'
    token: string
    errorCode: GitHubFixPrErrorCode
    body?: Record<string, unknown>
  }): Promise<T> {
    try {
      const res = await fetch(`${this.apiBaseUrl}${params.path}`, {
        method: params.method,
        redirect: 'error',
        headers: {
          Authorization: `Bearer ${params.token}`,
          Accept: 'application/vnd.github+json',
          'Content-Type': 'application/json',
          'X-GitHub-Api-Version': '2022-11-28',
        },
        body: params.body ? JSON.stringify(params.body) : undefined,
        signal: AbortSignal.timeout(this.timeoutMs),
      })

      if (!res.ok) {
        await res.body?.cancel()
        throw new GitHubFixPrWriterError(params.errorCode, res.status)
      }

      return (await res.json()) as T
    } catch (error) {
      if (error instanceof GitHubFixPrWriterError) {
        throw error
      }
      throw new GitHubFixPrWriterError(params.errorCode, null)
    }
  }

  private async buildTreeEntries(
    repoPrefix: string,
    token: string,
    patches: readonly FixPrFilePatch[]
  ): Promise<GitTreeEntry[]> {
    const entries: GitTreeEntry[] = []
    for (const patch of patches) {
      if (patch.mode === 'delete') {
        entries.push({ path: patch.path, mode: '100644', type: 'blob', sha: null })
        continue
      }
      const blob = await this.requestJson<{ sha: string }>({
        path: `${repoPrefix}/git/blobs`,
        method: 'POST',
        token,
        errorCode: 'github_pr_blob_failed',
        body: { content: patch.content ?? '', encoding: 'utf-8' },
      })
      entries.push({ path: patch.path, mode: '100644', type: 'blob', sha: blob.sha })
    }
    return entries
  }

  async createFixPr(input: CreateFixPrInput): Promise<CreatedFixPrResult> {
    if (input.patches.length === 0) {
      throw new GitHubFixPrWriterError('github_pr_empty_patches', null)
    }

    assertSafeGitHubPathSegment(input.owner, 'owner')
    assertSafeGitHubPathSegment(input.repo, 'repo')
    assertSafeGitRef(input.baseBranch, 'baseBranch')
    assertSafeGitRef(input.branchName, 'branchName')
    for (const patch of input.patches) {
      assertSafeRepoRelativePath(patch.path, 'github_rest_fix_pr_patch')
    }

    const owner = encodeURIComponent(input.owner)
    const repo = encodeURIComponent(input.repo)
    const baseBranchEncoded = encodeGitRefPath(input.baseBranch)
    const repoPrefix = `/repos/${owner}/${repo}`

    const baseRef = await this.requestJson<{ object: { sha: string } }>({
      path: `${repoPrefix}/git/ref/heads/${baseBranchEncoded}`,
      method: 'GET',
      token: input.token,
      errorCode: 'github_pr_ref_failed',
    })
    const baseCommitSha = baseRef.object?.sha
    if (!isValidGitCommitSha(baseCommitSha)) {
      throw new GitHubFixPrWriterError('github_pr_ref_failed', null)
    }

    const baseCommit = await this.requestJson<{ tree: { sha: string } }>({
      path: `${repoPrefix}/git/commits/${encodeURIComponent(baseCommitSha)}`,
      method: 'GET',
      token: input.token,
      errorCode: 'github_pr_commit_failed',
    })

    const treeEntries = await this.buildTreeEntries(repoPrefix, input.token, input.patches)
    const createdTree = await this.requestJson<{ sha: string }>({
      path: `${repoPrefix}/git/trees`,
      method: 'POST',
      token: input.token,
      errorCode: 'github_pr_tree_failed',
      body: { base_tree: baseCommit.tree.sha, tree: treeEntries },
    })

    const createdCommit = await this.requestJson<{ sha: string }>({
      path: `${repoPrefix}/git/commits`,
      method: 'POST',
      token: input.token,
      errorCode: 'github_pr_commit_failed',
      body: {
        message: input.commitMessage,
        tree: createdTree.sha,
        parents: [baseCommitSha],
      },
    })

    await this.requestJson<{ ref: string }>({
      path: `${repoPrefix}/git/refs`,
      method: 'POST',
      token: input.token,
      errorCode: 'github_pr_branch_failed',
      body: { ref: `refs/heads/${input.branchName}`, sha: createdCommit.sha },
    })

    const pr = await this.requestJson<{ html_url: string; number: number }>({
      path: `${repoPrefix}/pulls`,
      method: 'POST',
      token: input.token,
      errorCode: 'github_pr_create_failed',
      body: {
        title: input.prTitle,
        body: input.prBody,
        head: input.branchName,
        base: input.baseBranch,
        draft: input.isDraft,
      },
    })

    return {
      prUrl: pr.html_url,
      prNumber: pr.number,
      branchName: input.branchName,
      commitSha: createdCommit.sha,
      isDraft: input.isDraft,
    }
  }
}

export interface RecordedInMemoryPr extends CreatedFixPrResult {
  owner: string
  repo: string
  baseBranch: string
  prTitle: string
  prBody: string
  patches: FixPrFilePatch[]
}

/**
 * Deterministic in-memory Fix PR writer for K09 tests and offline verification.
 * Intentionally never stores raw installation tokens in recorded PR objects.
 */
export class InMemoryFixPrWriter implements GitHubFixPrWriter {
  readonly createdPrs: RecordedInMemoryPr[] = []
  private nextPrNumber = 1

  async createFixPr(input: CreateFixPrInput): Promise<CreatedFixPrResult> {
    if (input.patches.length === 0) {
      throw new GitHubFixPrWriterError('github_pr_empty_patches', null)
    }

    assertSafeGitHubPathSegment(input.owner, 'owner')
    assertSafeGitHubPathSegment(input.repo, 'repo')
    assertSafeGitRef(input.baseBranch, 'baseBranch')
    assertSafeGitRef(input.branchName, 'branchName')
    for (const patch of input.patches) {
      assertSafeRepoRelativePath(patch.path, 'in_memory_fix_pr_patch')
    }

    const prNumber = this.nextPrNumber++
    const commitSha = `sandbox_commit_${String(prNumber).padStart(4, '0')}`
    const prUrl = `https://github.com/${input.owner}/${input.repo}/pull/${prNumber}`

    const record: RecordedInMemoryPr = {
      owner: input.owner,
      repo: input.repo,
      baseBranch: input.baseBranch,
      branchName: input.branchName,
      commitSha,
      prUrl,
      prNumber,
      isDraft: input.isDraft,
      prTitle: input.prTitle,
      prBody: input.prBody,
      patches: input.patches.map((p) => ({ ...p })),
    }
    this.createdPrs.push(record)

    return {
      prUrl,
      prNumber,
      branchName: input.branchName,
      commitSha,
      isDraft: input.isDraft,
    }
  }
}
