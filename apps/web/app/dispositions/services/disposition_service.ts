import { randomBytes } from 'node:crypto'
import { Redactor } from '@gotchaslop/audit-engine/redactor'
import { LucidDispositionRepository } from '../repositories/lucid_disposition_repository.js'
import type { DispositionRepository } from '../repositories/disposition_repository.js'
import {
  DISPOSITION_STATUSES,
  MAX_DISPOSITION_RATIONALE_LENGTH,
  type DispositionStatus,
  type ListDispositionsOutcome,
  type RecordDispositionOutcome,
} from '../types.js'

export interface DispositionServiceOptions {
  redactionServerKey?: string
}

function isDispositionStatus(value: unknown): value is DispositionStatus {
  return typeof value === 'string' && (DISPOSITION_STATUSES as readonly string[]).includes(value)
}

function normalizeRationale(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null
  }
  const trimmed = value.trim()
  if (trimmed.length === 0 || trimmed.length > MAX_DISPOSITION_RATIONALE_LENGTH) {
    return null
  }
  return trimmed
}

/**
 * Enforces workspace isolation (zero IDOR), closed disposition statuses,
 * required rationale (1..2000 chars), secret redaction, and actor attribution before persistence.
 */
export class DispositionService {
  private readonly fallbackKey: string

  constructor(
    private readonly repository: DispositionRepository = new LucidDispositionRepository(),
    private readonly options: DispositionServiceOptions = {},
    private readonly redactor: Redactor = new Redactor()
  ) {
    this.fallbackKey = randomBytes(32).toString('hex')
  }

  private getServerKey(): string {
    return (
      this.options.redactionServerKey ??
      process.env.REDACTION_HMAC_KEY ??
      process.env.APP_KEY ??
      this.fallbackKey
    )
  }

  async recordDisposition(input: {
    workspaceId: string
    findingId: string
    disposition: unknown
    rationale: unknown
    actorUserId: number | null | undefined
  }): Promise<RecordDispositionOutcome> {
    if (!isDispositionStatus(input.disposition)) {
      return { ok: false, status: 422, error: 'invalid_disposition_status' }
    }

    const rationale = normalizeRationale(input.rationale)
    if (!rationale) {
      return { ok: false, status: 422, error: 'invalid_rationale' }
    }

    if (
      typeof input.actorUserId !== 'number' ||
      !Number.isInteger(input.actorUserId) ||
      input.actorUserId <= 0
    ) {
      return { ok: false, status: 403, error: 'actor_required' }
    }

    const scope = await this.repository.findFindingScope(input.findingId)
    if (!scope) {
      return { ok: false, status: 404, error: 'finding_not_found' }
    }
    if (scope.workspaceId !== input.workspaceId) {
      return { ok: false, status: 403, error: 'forbidden_workspace' }
    }

    const scrubbedRationale = this.redactor.redactString(rationale, {
      targetId: scope.scanExecutionId,
      serverKey: this.getServerKey(),
    }).text

    const created = await this.repository.createDisposition({
      workspaceId: input.workspaceId,
      findingId: input.findingId,
      disposition: input.disposition,
      note: scrubbedRationale,
      actorUserId: input.actorUserId,
    })

    return { ok: true, disposition: created }
  }

  async listDispositionsForFinding(input: {
    workspaceId: string
    findingId: string
  }): Promise<ListDispositionsOutcome> {
    const scope = await this.repository.findFindingScope(input.findingId)
    if (!scope) {
      return { ok: false, status: 404, error: 'finding_not_found' }
    }
    if (scope.workspaceId !== input.workspaceId) {
      return { ok: false, status: 403, error: 'forbidden_workspace' }
    }

    const dispositions = await this.repository.listDispositionsForFinding(
      input.workspaceId,
      input.findingId
    )
    return { ok: true, dispositions }
  }
}
