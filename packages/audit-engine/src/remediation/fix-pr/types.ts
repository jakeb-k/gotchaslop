import type { Redactor, RedactionContext } from '../../redactor/index.js'
import type {
  AppFrameworkStack,
  PlatformDetectionResult,
  RepoFileEntry,
} from '../../repo-analyzer/types.js'
import type { BuilderPromptResult, FindingWithOptionalEvidence } from '../prompts/types.js'
import type { ProposedRegressionTest } from '../regression-tests/types.js'
import type { BuilderPlatformTarget, RemediationScoreResult } from '../types.js'

export type FixPrFileOperation = 'upsert' | 'delete'

export interface FixPrFilePatch {
  path: string
  mode: FixPrFileOperation
  content: string | null
  sha: null | undefined
  description: string
}

export interface BuildFixPrPlanInput {
  finding: FindingWithOptionalEvidence
  files?: readonly RepoFileEntry[]
  platform?: BuilderPlatformTarget | PlatformDetectionResult | string | null
  framework?: AppFrameworkStack | string | null
  hasCiWorkflows?: boolean
  score?: RemediationScoreResult
  redactionContext: RedactionContext
  redactor?: Redactor
  extraSecretLiterals?: readonly string[]
  baseBranch?: string
}

export interface FixPrPlan {
  findingId: string
  ruleId: string
  platform: BuilderPlatformTarget
  framework: AppFrameworkStack
  ciWorkflowDetected: boolean
  isDraft: boolean
  draftReasons: string[]
  requiresKeyRotation: boolean
  deployEnvParityWarning: string | null
  keyRotationNotice: string | null
  baseBranch: string
  branchName: string
  commitMessage: string
  prTitle: string
  prBody: string
  patches: FixPrFilePatch[]
  proposedRegressionTests: ProposedRegressionTest[]
  builderPrompt: BuilderPromptResult
  score: RemediationScoreResult
  canOpenPr: boolean
}

export interface CreateFixPrInput {
  owner: string
  repo: string
  baseBranch: string
  branchName: string
  commitMessage: string
  prTitle: string
  prBody: string
  isDraft: boolean
  patches: readonly FixPrFilePatch[]
  token: string
}

export interface CreatedFixPrResult {
  prUrl: string
  prNumber: number
  branchName: string
  commitSha: string
  isDraft: boolean
}

export interface GitHubFixPrWriter {
  createFixPr(input: CreateFixPrInput): Promise<CreatedFixPrResult>
}

export interface GitHubRestFixPrWriterConfig {
  apiBaseUrl?: string
  timeoutMs?: number
  allowInsecureLocalhostForTests?: boolean
}
