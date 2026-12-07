import { randomUUID } from 'node:crypto'
import type {
  CreateDispositionInput,
  FindingDispositionRecord,
  FindingScopeRecord,
} from '../types.js'

export interface DispositionRepository {
  findFindingScope(findingId: string): Promise<FindingScopeRecord | null>
  createDisposition(input: CreateDispositionInput): Promise<FindingDispositionRecord>
  listDispositionsForFinding(
    workspaceId: string,
    findingId: string
  ): Promise<FindingDispositionRecord[]>
}

export class InMemoryDispositionRepository implements DispositionRepository {
  readonly findings = new Map<string, FindingScopeRecord>()
  readonly dispositions: FindingDispositionRecord[] = []

  async findFindingScope(findingId: string): Promise<FindingScopeRecord | null> {
    return this.findings.get(findingId) ?? null
  }

  async createDisposition(input: CreateDispositionInput): Promise<FindingDispositionRecord> {
    const now = new Date().toISOString()
    const record: FindingDispositionRecord = {
      id: randomUUID(),
      workspaceId: input.workspaceId,
      findingId: input.findingId,
      disposition: input.disposition,
      rationale: input.note,
      actorUserId: input.actorUserId,
      createdAt: now,
      updatedAt: now,
    }
    this.dispositions.push(record)
    return record
  }

  async listDispositionsForFinding(
    workspaceId: string,
    findingId: string
  ): Promise<FindingDispositionRecord[]> {
    return this.dispositions
      .filter((item) => item.workspaceId === workspaceId && item.findingId === findingId)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
  }
}
