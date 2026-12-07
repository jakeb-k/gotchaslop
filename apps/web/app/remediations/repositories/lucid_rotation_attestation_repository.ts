import { randomUUID } from 'node:crypto'
import type SecretRotationAttestation from '#models/secret_rotation_attestation'
import type {
  RotationAttestationRecord,
  RotationAttestationRepository,
  RotationTargetScope,
  UpsertRotationAttestationInput,
} from './rotation_attestation_repository.js'

function serializeAttestation(row: SecretRotationAttestation): RotationAttestationRecord {
  const nowIso = new Date().toISOString()
  return {
    id: row.id,
    workspaceId: row.workspaceId,
    targetId: row.targetId,
    secretFingerprintHmac: row.secretFingerprintHmac,
    providerNote: row.providerNote ?? null,
    attestedByUserId: row.attestedByUserId ?? null,
    attestedAt: row.attestedAt?.toISO() ?? nowIso,
    createdAt: row.createdAt?.toISO() ?? nowIso,
  }
}

export class LucidRotationAttestationRepository implements RotationAttestationRepository {
  async findTargetScope(targetId: string): Promise<RotationTargetScope | null> {
    const { default: Target } = await import('#models/target')
    const target = await Target.find(targetId)
    if (!target) return null
    return { id: target.id, workspaceId: target.workspaceId }
  }

  async upsertAttestation(
    input: UpsertRotationAttestationInput
  ): Promise<RotationAttestationRecord> {
    const { default: db } = await import('@adonisjs/lucid/services/db')
    const { default: SecretRotationAttestationModel } =
      await import('#models/secret_rotation_attestation')
    const now = new Date()

    await db
      .knexQuery()
      .into('secret_rotation_attestations')
      .insert({
        id: randomUUID(),
        workspace_id: input.workspaceId,
        target_id: input.targetId,
        secret_fingerprint_hmac: input.secretFingerprintHmac,
        provider_note: input.providerNote,
        attested_by_user_id: input.attestedByUserId,
        attested_at: now,
        created_at: now,
      })
      .onConflict(['target_id', 'secret_fingerprint_hmac'])
      .merge({
        workspace_id: input.workspaceId,
        provider_note: input.providerNote,
        attested_by_user_id: input.attestedByUserId,
        attested_at: now,
      })

    const saved = await SecretRotationAttestationModel.query()
      .where('targetId', input.targetId)
      .where('secretFingerprintHmac', input.secretFingerprintHmac)
      .firstOrFail()
    return serializeAttestation(saved)
  }

  async listForTarget(workspaceId: string, targetId: string): Promise<RotationAttestationRecord[]> {
    const { default: SecretRotationAttestationModel } =
      await import('#models/secret_rotation_attestation')
    const rows = await SecretRotationAttestationModel.query()
      .where('workspaceId', workspaceId)
      .where('targetId', targetId)
      .orderBy('attestedAt', 'desc')
    return rows.map(serializeAttestation)
  }
}
