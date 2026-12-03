import type { AuditFinding, JurisdictionProfile } from '../contracts.js'

export type AiBuilderPlatform = 'lovable' | 'bolt' | 'v0' | 'replit' | 'cursor' | 'unknown'

export type AppFrameworkStack = 'nextjs' | 'vite_react' | 'express' | 'node' | 'unknown'

export type RepoTestRunner = 'vitest' | 'jest' | 'playwright' | 'node_test' | 'none'

export interface RepoFileEntry {
  path: string
  content: string
}

export interface PlatformDetectionResult {
  builder: AiBuilderPlatform
  buildersDetected: AiBuilderPlatform[]
  framework: AppFrameworkStack
  frameworksDetected: AppFrameworkStack[]
  signals: string[]
  hasCiWorkflows: boolean
  testRunner: RepoTestRunner
}

export interface RepoAnalysisInput {
  targetId: string
  serverKey: string
  jurisdiction?: JurisdictionProfile
  files?: readonly RepoFileEntry[]
  localRepoPath?: string
}

export interface RepoAnalysisResult {
  targetId: string
  jurisdiction: JurisdictionProfile
  platform: PlatformDetectionResult
  findings: AuditFinding[]
  redactedSecretCount: number
  scannedFileCount: number
  analyzerVersion: string
}

export interface RawRepoFinding {
  rule: AuditFinding['rule']
  classification: AuditFinding['classification']
  severity: AuditFinding['severity']
  title: string
  summary: string
  rawSnippet: string
  location: string
  confidenceLevel: AuditFinding['confidenceLevel']
  regressionRiskTier: AuditFinding['regressionRiskTier']
  extraSecretLiterals?: readonly string[]
}
