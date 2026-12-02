import Target from '#models/target'
import TargetVerification from '#models/target_verification'
import type {
  TargetAuthorityRepository,
  TargetRecord,
  TargetVerificationRecord,
} from '../services/target_authority_guard.js'

export class LucidTargetRepository implements TargetAuthorityRepository {
  async findTargetById(targetId: string): Promise<TargetRecord | null> {
    const target = await Target.find(targetId)
    if (!target) {
      return null
    }
    return {
      id: target.id,
      workspaceId: target.workspaceId,
      url: target.url,
      kind: target.kind,
      verificationStatus: target.verificationStatus,
      demoSlug: target.demoSlug,
    }
  }

  async listVerificationsForTarget(
    targetId: string,
    workspaceId: string
  ): Promise<TargetVerificationRecord[]> {
    const rows = await TargetVerification.query()
      .where('targetId', targetId)
      .andWhere('workspaceId', workspaceId)
      .orderBy('createdAt', 'desc')

    return rows.map((row) => ({
      id: row.id,
      targetId: row.targetId,
      workspaceId: row.workspaceId,
      method: row.method,
      status: row.status,
      verifiedAt: row.verifiedAt ? row.verifiedAt.toISO() : null,
      revokedAt: row.revokedAt ? row.revokedAt.toISO() : null,
    }))
  }
}
