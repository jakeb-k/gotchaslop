import { randomBytes } from 'node:crypto'
import { Redactor } from '@gotchaslop/audit-engine/redactor'
import { LucidRotationAttestationRepository } from '../repositories/lucid_rotation_attestation_repository.js'
import {
  MAX_PROVIDER_NOTE_LENGTH,
  SECRET_FINGERPRINT_HEX_RE,
  type RotationAttestationRecord,
  type RotationAttestationRepository,
} from '../repositories/rotation_attestation_repository.js'

export interface RotationAttestationServiceOptions {
  redactionServerKey?: string
}

export type RotationErrorCode =
  | 'target_not_found'
  | 'forbidden_workspace'
  | 'invalid_secret_fingerprint'
  | 'invalid_provider_note'
  | 'actor_required'

export type RecordRotationAttestationOutcome =
  | { ok: true; attestation: RotationAttestationRecord }
  | { ok: false; status: 403 | 404 | 422; error: RotationErrorCode }

export type ListRotationAttestationsOutcome =
  | { ok: true; attestations: RotationAttestationRecord[] }
  | { ok: false; status: 403 | 404; error: 'target_not_found' | 'forbidden_workspace' }

function normalizeFingerprint(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const trimmed = value.trim().toLowerCase()
  return SECRET_FINGERPRINT_HEX_RE.test(trimmed) ? trimmed : null
}

function normalizeProviderNote(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const trimmed = value.trim()
  if (trimmed.length === 0 || trimmed.length > MAX_PROVIDER_NOTE_LENGTH) return null
  return trimmed
}

/**
 * Enforces workspace IDOR isolation, HMAC fingerprint validation, provider-note
 * secret redaction, and actor attribution for key-rotation attestations (Contract C09).
 */
export class RotationAttestationService {
  private readonly fallbackKey: string

  constructor(
    private readonly repository: RotationAttestationRepository = new LucidRotationAttestationRepository(),
    private readonly options: RotationAttestationServiceOptions = {},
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

  private async authorizeTarget(
    workspaceId: string,
    targetId: string
  ): Promise<
    | { ok: true; targetId: string }
    | { ok: false; status: 403 | 404; error: 'target_not_found' | 'forbidden_workspace' }
  > {
    const scope = await this.repository.findTargetScope(targetId)
    if (!scope) {
      return { ok: false, status: 404, error: 'target_not_found' }
    }
    if (scope.workspaceId !== workspaceId) {
      return { ok: false, status: 403, error: 'forbidden_workspace' }
    }
    return { ok: true, targetId: scope.id }
  }

  async recordAttestation(input: {
    workspaceId: string
    targetId: string
    secretFingerprintHmac: unknown
    providerNote: unknown
    attestedByUserId: number | null | undefined
  }): Promise<RecordRotationAttestationOutcome> {
    const fingerprint = normalizeFingerprint(input.secretFingerprintHmac)
    if (!fingerprint) {
      return { ok: false, status: 422, error: 'invalid_secret_fingerprint' }
    }

    const note = normalizeProviderNote(input.providerNote)
    if (!note) {
      return { ok: false, status: 422, error: 'invalid_provider_note' }
    }

    if (
      typeof input.attestedByUserId !== 'number' ||
      !Number.isInteger(input.attestedByUserId) ||
      input.attestedByUserId <= 0
    ) {
      return { ok: false, status: 403, error: 'actor_required' }
    }

    const authz = await this.authorizeTarget(input.workspaceId, input.targetId)
    if (!authz.ok) return authz

    const scrubbedNote = this.redactor
      .redactString(note, {
        targetId: authz.targetId,
        serverKey: this.getServerKey(),
      })
      .text.slice(0, MAX_PROVIDER_NOTE_LENGTH)

    const attestation = await this.repository.upsertAttestation({
      workspaceId: input.workspaceId,
      targetId: authz.targetId,
      secretFingerprintHmac: fingerprint,
      providerNote: scrubbedNote,
      attestedByUserId: input.attestedByUserId,
    })
    return { ok: true, attestation }
  }

  async listForTarget(input: {
    workspaceId: string
    targetId: string
  }): Promise<ListRotationAttestationsOutcome> {
    const authz = await this.authorizeTarget(input.workspaceId, input.targetId)
    if (!authz.ok) return authz

    const attestations = await this.repository.listForTarget(input.workspaceId, authz.targetId)
    return { ok: true, attestations }
  }
}
