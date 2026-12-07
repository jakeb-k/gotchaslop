import { randomUUID } from 'node:crypto'
import type {
  CreateRemediationPlanInput,
  RemediationFindingContext,
  RemediationPlanRecord,
} from '../types.js'

export interface RemediationRepository {
  findFindingContext(findingId: string): Promise<RemediationFindingContext | null>
  createPlan(input: CreateRemediationPlanInput): Promise<RemediationPlanRecord>
  listPlansForFinding(workspaceId: string, findingId: string): Promise<RemediationPlanRecord[]>
}

/**
 * In-memory RemediationRepository for K09 remediation orchestration tests.
 */
export class InMemoryRemediationRepository implements RemediationRepository {
  readonly findings = new Map<string, RemediationFindingContext>()
  readonly plans: RemediationPlanRecord[] = []

  async findFindingContext(findingId: string): Promise<RemediationFindingContext | null> {
    const found = this.findings.get(findingId)
    return found ? { ...found } : null
  }

  async createPlan(input: CreateRemediationPlanInput): Promise<RemediationPlanRecord> {
    const record: RemediationPlanRecord = {
      id: randomUUID(),
      workspaceId: input.workspaceId,
      scanExecutionId: input.scanExecutionId,
      findingId: input.findingId,
      confidenceLevel: input.confidenceLevel,
      regressionRiskTier: input.regressionRiskTier,
      status: input.status,
      prUrl: input.prUrl,
      prNumber: input.prNumber,
      branchName: input.branchName,
      builderPrompt: input.builderPrompt,
      proposedTests: input.proposedTests.map((t) => ({ ...t })),
      createdAt: new Date().toISOString(),
      updatedAt: null,
    }
    this.plans.unshift(record)
    return record
  }

  async listPlansForFinding(
    workspaceId: string,
    findingId: string
  ): Promise<RemediationPlanRecord[]> {
    return this.plans.filter(
      (plan) => plan.workspaceId === workspaceId && plan.findingId === findingId
    )
  }
}
