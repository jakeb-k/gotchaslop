export const DISPOSITION_STATUSES = [
  'false_positive',
  'not_applicable',
  'needs_expert_review',
  'withdrawn',
] as const

export type DispositionStatus = (typeof DISPOSITION_STATUSES)[number]

export const MAX_DISPOSITION_RATIONALE_LENGTH = 2000

export interface FindingScopeRecord {
  id: string
  workspaceId: string
  scanExecutionId: string
}

export interface FindingDispositionRecord {
  id: string
  workspaceId: string
  findingId: string
  disposition: DispositionStatus
  rationale: string
  actorUserId: number | null
  createdAt: string
  updatedAt: string | null
}

export interface CreateDispositionInput {
  workspaceId: string
  findingId: string
  disposition: DispositionStatus
  note: string
  actorUserId: number
}

export type RecordDispositionOutcome =
  | {
      ok: true
      disposition: FindingDispositionRecord
    }
  | {
      ok: false
      status: 403 | 404 | 422
      error:
        | 'finding_not_found'
        | 'forbidden_workspace'
        | 'invalid_disposition_status'
        | 'invalid_rationale'
        | 'actor_required'
    }

export type ListDispositionsOutcome =
  | {
      ok: true
      dispositions: FindingDispositionRecord[]
    }
  | {
      ok: false
      status: 403 | 404
      error: 'finding_not_found' | 'forbidden_workspace'
    }
