import type { Redactor, RedactionContext } from '../../redactor/index.js'
import type {
  AppFrameworkStack,
  PlatformDetectionResult,
  RepoFileEntry,
} from '../../repo-analyzer/types.js'
import type { FindingWithOptionalEvidence } from '../prompts/types.js'
import type { BuilderPlatformTarget } from '../types.js'

export type AdaptiveTestRunner = 'vitest' | 'jest' | 'playwright' | 'node_test'

export interface ProposedRegressionTest {
  path: string
  runner: AdaptiveTestRunner
  content: string
  description: string
}

export interface RegressionTestEnvironment {
  runner: AdaptiveTestRunner
  ciWorkflowDetected: boolean
  detectedFromPackageJson: boolean
  framework: AppFrameworkStack
  platform: BuilderPlatformTarget
}

export interface DetectRegressionEnvInput {
  files?: readonly RepoFileEntry[]
  platform?: BuilderPlatformTarget | PlatformDetectionResult | string | null
  framework?: AppFrameworkStack | string | null
  hasCiWorkflows?: boolean
  preferredRunner?: AdaptiveTestRunner
}

export interface GenerateRegressionTestsInput extends DetectRegressionEnvInput {
  finding: FindingWithOptionalEvidence
  redactionContext?: RedactionContext
  redactor?: Redactor
  extraSecretLiterals?: readonly string[]
}

export interface GenerateRegressionTestsResult {
  environment: RegressionTestEnvironment
  proposedRegressionTests: ProposedRegressionTest[]
}
