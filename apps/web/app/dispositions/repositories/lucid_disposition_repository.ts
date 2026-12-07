import type FindingDisposition from '#models/finding_disposition'
import type {
  CreateDispositionInput,
  FindingDispositionRecord,
  FindingScopeRecord,
} from '../types.js'
import type { DispositionRepository } from './disposition_repository.js'

function serializeDisposition(row: FindingDisposition): FindingDispositionRecord {
  return {
    id: row.id,
    workspaceId: row.workspaceId,
    findingId: row.findingId,
    disposition: row.disposition,
    rationale: row.note ?? '',
    actorUserId: row.actorUserId,
    createdAt: row.createdAt.toISO() ?? new Date().toISOString(),
    updatedAt: row.updatedAt?.toISO() ?? null,
  }
}

export class LucidDispositionRepository implements DispositionRepository {
  async findFindingScope(findingId: string): Promise<FindingScopeRecord | null> {
    const { default: Finding } = await import('#models/finding')
    const finding = await Finding.find(findingId)
    if (!finding) {
      return null
    }
    return {
      id: finding.id,
      workspaceId: finding.workspaceId,
      scanExecutionId: finding.scanExecutionId,
    }
  }

  async createDisposition(input: CreateDispositionInput): Promise<FindingDispositionRecord> {
    const { default: FindingDispositionModel } = await import('#models/finding_disposition')
    const created = await FindingDispositionModel.create({
      workspaceId: input.workspaceId,
      findingId: input.findingId,
      disposition: input.disposition,
      note: input.note,
      actorUserId: input.actorUserId,
    })
    return serializeDisposition(created)
  }

  async listDispositionsForFinding(
    workspaceId: string,
    findingId: string
  ): Promise<FindingDispositionRecord[]> {
    const { default: FindingDispositionModel } = await import('#models/finding_disposition')
    const rows = await FindingDispositionModel.query()
      .where('workspaceId', workspaceId)
      .where('findingId', findingId)
      .orderBy('createdAt', 'desc')

    return rows.map(serializeDisposition)
  }
}
