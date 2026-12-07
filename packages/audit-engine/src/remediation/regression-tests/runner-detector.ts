import { detectRepoPlatform } from '../../repo-analyzer/platform-detector.js'
import type {
  AppFrameworkStack,
  PlatformDetectionResult,
  RepoFileEntry,
  RepoTestRunner,
} from '../../repo-analyzer/types.js'
import { normalizeBuilderPlatform } from '../scorer/index.js'
import type {
  AdaptiveTestRunner,
  DetectRegressionEnvInput,
  RegressionTestEnvironment,
} from './types.js'

const VALID_FRAMEWORKS = new Set<AppFrameworkStack>([
  'nextjs',
  'vite_react',
  'express',
  'node',
  'unknown',
])

function isPlatformDetectionResult(value: unknown): value is PlatformDetectionResult {
  return (
    typeof value === 'object' &&
    value !== null &&
    'hasCiWorkflows' in value &&
    'testRunner' in value &&
    'framework' in value
  )
}

function mapRepoRunnerToAdaptive(runner: RepoTestRunner): {
  runner: AdaptiveTestRunner
  detectedFromPackageJson: boolean
} {
  if (runner === 'vitest' || runner === 'jest' || runner === 'playwright') {
    return { runner, detectedFromPackageJson: true }
  }
  if (runner === 'node_test') {
    return { runner: 'node_test', detectedFromPackageJson: true }
  }
  return { runner: 'node_test', detectedFromPackageJson: false }
}

function resolveFramework(
  inputFramework: AppFrameworkStack | string | null | undefined,
  detected: PlatformDetectionResult | null
): AppFrameworkStack {
  if (typeof inputFramework === 'string' && VALID_FRAMEWORKS.has(inputFramework as AppFrameworkStack)) {
    return inputFramework as AppFrameworkStack
  }
  if (detected && VALID_FRAMEWORKS.has(detected.framework)) {
    return detected.framework
  }
  return 'unknown'
}

function hasCiWorkflowFiles(files?: readonly RepoFileEntry[]): boolean {
  if (!files || files.length === 0) return false
  return files.some((file) => /^\.github\/workflows\/.+\.(yml|yaml)$/i.test(file.path))
}

function resolveCiWorkflowDetected(
  input: DetectRegressionEnvInput,
  hasFiles: boolean,
  detected: PlatformDetectionResult | null
): boolean {
  if (typeof input.hasCiWorkflows === 'boolean') return input.hasCiWorkflows
  if (hasFiles) return hasCiWorkflowFiles(input.files)
  return detected?.hasCiWorkflows ?? false
}

/**
 * Detects the target repository's installed test runner (`vitest`, `jest`,
 * `playwright`, or zero-dependency `node_test` fallback) and CI workflow
 * presence purely from static repository files (`package.json`, `.github/workflows/*`)
 * without ever executing `npm install` or customer code.
 */
export function detectRegressionTestEnvironment(
  input: DetectRegressionEnvInput
): RegressionTestEnvironment {
  const hasFiles = Array.isArray(input.files) && input.files.length > 0
  const fromFiles = hasFiles ? detectRepoPlatform(input.files!) : null
  const fromPlatform = isPlatformDetectionResult(input.platform) ? input.platform : null
  const detected = fromFiles ?? fromPlatform

  const ciWorkflowDetected = resolveCiWorkflowDetected(input, hasFiles, detected)

  const runnerSelection = input.preferredRunner
    ? { runner: input.preferredRunner, detectedFromPackageJson: false }
    : mapRepoRunnerToAdaptive(detected?.testRunner ?? 'none')

  const platform = normalizeBuilderPlatform(input.platform ?? detected)
  const framework = resolveFramework(input.framework, detected)

  return {
    runner: runnerSelection.runner,
    ciWorkflowDetected,
    detectedFromPackageJson: runnerSelection.detectedFromPackageJson,
    framework,
    platform,
  }
}
