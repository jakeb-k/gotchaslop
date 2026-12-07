import { randomUUID } from 'node:crypto'

export const MAX_PROVIDER_NOTE_LENGTH = 500
export const SECRET_FINGERPRINT_HEX_RE = /^[0-9a-f]{16,128}$/i

export interface RotationTargetScope {
  id: string
  workspaceId: string
}

export interface RotationAttestationRecord {
  id: string
  workspaceId: string
  targetId: string
  secretFingerprintHmac: string
  providerNote: string | null
  attestedByUserId: number | null
  attestedAt: string
  createdAt: string
}

export interface UpsertRotationAttestationInput {
  workspaceId: string
  targetId: string
  secretFingerprintHmac: string
  providerNote: string
  attestedByUserId: number
}

export interface RotationAttestationRepository {
  findTargetScope(targetId: string): Promise<RotationTargetScope | null>
  upsertAttestation(input: UpsertRotationAttestationInput): Promise<RotationAttestationRecord>
  listForTarget(workspaceId: string, targetId: string): Promise<RotationAttestationRecord[]>
}

export class InMemoryRotationAttestationRepository implements RotationAttestationRepository {
  readonly targets = new Map<string, RotationTargetScope>()
  readonly attestations: RotationAttestationRecord[] = []

  async findTargetScope(targetId: string): Promise<RotationTargetScope | null> {
    const found = this.targets.get(targetId)
    return found ? { ...found } : null
  }

  async upsertAttestation(
    input: UpsertRotationAttestationInput
  ): Promise<RotationAttestationRecord> {
    const now = new Date().toISOString()
    const existingIndex = this.attestations.findIndex(
      (item) =>
        item.targetId === input.targetId &&
        item.secretFingerprintHmac === input.secretFingerprintHmac
    )

    if (existingIndex >= 0) {
      const existing = this.attestations[existingIndex]
      const updated: RotationAttestationRecord = {
        ...existing,
        workspaceId: input.workspaceId,
        providerNote: input.providerNote,
        attestedByUserId: input.attestedByUserId,
        attestedAt: now,
      }
      this.attestations[existingIndex] = updated
      return { ...updated }
    }

    const created: RotationAttestationRecord = {
      id: randomUUID(),
      workspaceId: input.workspaceId,
      targetId: input.targetId,
      secretFingerprintHmac: input.secretFingerprintHmac,
      providerNote: input.providerNote,
      attestedByUserId: input.attestedByUserId,
      attestedAt: now,
      createdAt: now,
    }
    this.attestations.unshift(created)
    return { ...created }
  }

  async listForTarget(workspaceId: string, targetId: string): Promise<RotationAttestationRecord[]> {
    return this.attestations
      .filter((item) => item.workspaceId === workspaceId && item.targetId === targetId)
      .map((item) => ({ ...item }))
  }
}
