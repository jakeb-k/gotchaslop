export type TargetKind = 'synthetic_showcase' | 'external_url'
export type TargetVerificationStatus = 'pre_authorized' | 'unverified' | 'verified' | 'revoked'
export type VerificationMethod = 'well_known_file' | 'html_meta_tag' | 'github_repo_binding'
export type VerificationProofStatus = 'pending' | 'verified' | 'revoked' | 'failed'

export interface TargetRecord {
  id: string
  workspaceId: string
  url: string
  kind: TargetKind
  verificationStatus: TargetVerificationStatus
  demoSlug: string | null
}

export interface TargetVerificationRecord {
  id: string
  targetId: string
  workspaceId: string
  method: VerificationMethod
  status: VerificationProofStatus
  verifiedAt: string | Date | null
  revokedAt: string | Date | null
}

export interface TargetAuthorityRepository {
  findTargetById(targetId: string): Promise<TargetRecord | null>
  listVerificationsForTarget(
    targetId: string,
    workspaceId: string
  ): Promise<TargetVerificationRecord[]>
}

export type TargetAuthorityDenyReason =
  | 'target_not_found'
  | 'forbidden_workspace'
  | 'external_onboarding_disabled'
  | 'verification_revoked'
  | 'unverified_external_target'
  | 'invalid_showcase_target'

export type TargetAuthorityDecision =
  | {
      allowed: true
      reason: 'pre_authorized_showcase' | 'verified_external_target'
      target: TargetRecord
      activeVerification: TargetVerificationRecord | null
    }
  | {
      allowed: false
      reason: TargetAuthorityDenyReason
      target: TargetRecord | null
    }

export interface TargetAuthorityOptions {
  externalOnboardingEnabled?: boolean
  allowedShowcaseOrigins?: readonly string[]
}

const BUILTIN_SHOWCASE_ORIGIN = 'http://demo-vibe-saas:4173'
const LOCAL_DEV_SHOWCASE_ORIGINS: readonly string[] = [
  'http://localhost:4173',
  'http://127.0.0.1:4173',
]

export function getDefaultShowcaseOrigins(
  nodeEnv: string | undefined = process.env.NODE_ENV
): readonly string[] {
  return nodeEnv !== 'production'
    ? [BUILTIN_SHOWCASE_ORIGIN, ...LOCAL_DEV_SHOWCASE_ORIGINS]
    : [BUILTIN_SHOWCASE_ORIGIN]
}

export const DEFAULT_SHOWCASE_ORIGINS: readonly string[] = getDefaultShowcaseOrigins()

export function isAllowedShowcaseUrl(
  rawUrl: string,
  allowedOrigins: readonly string[] = getDefaultShowcaseOrigins()
): boolean {
  let parsed: URL
  try {
    parsed = new URL(rawUrl)
  } catch {
    return false
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return false
  }
  return allowedOrigins.includes(parsed.origin)
}

function isActiveVerificationProof(proof: TargetVerificationRecord, target: TargetRecord): boolean {
  return (
    proof.targetId === target.id &&
    proof.workspaceId === target.workspaceId &&
    proof.status === 'verified' &&
    proof.verifiedAt !== null &&
    proof.revokedAt === null
  )
}

function hasRevokedProof(proofs: readonly TargetVerificationRecord[]): boolean {
  return proofs.some((proof) => proof.status === 'revoked' || proof.revokedAt !== null)
}

function evaluateShowcaseTarget(
  target: TargetRecord,
  allowedOrigins: readonly string[]
): TargetAuthorityDecision {
  if (target.verificationStatus === 'revoked') {
    return { allowed: false, reason: 'verification_revoked', target }
  }
  if (
    target.verificationStatus !== 'pre_authorized' ||
    !isAllowedShowcaseUrl(target.url, allowedOrigins)
  ) {
    return { allowed: false, reason: 'invalid_showcase_target', target }
  }
  return {
    allowed: true,
    reason: 'pre_authorized_showcase',
    target,
    activeVerification: null,
  }
}

function evaluateExternalTarget(
  target: TargetRecord,
  verifications: readonly TargetVerificationRecord[],
  externalOnboardingEnabled: boolean
): TargetAuthorityDecision {
  if (target.verificationStatus === 'revoked') {
    return { allowed: false, reason: 'verification_revoked', target }
  }

  const activeProof =
    verifications.find((proof) => isActiveVerificationProof(proof, target)) ?? null

  if (!activeProof) {
    const reason: TargetAuthorityDenyReason = hasRevokedProof(verifications)
      ? 'verification_revoked'
      : 'unverified_external_target'
    return { allowed: false, reason, target }
  }

  if (target.verificationStatus !== 'verified') {
    return { allowed: false, reason: 'unverified_external_target', target }
  }

  if (!externalOnboardingEnabled) {
    return { allowed: false, reason: 'external_onboarding_disabled', target }
  }

  return {
    allowed: true,
    reason: 'verified_external_target',
    target,
    activeVerification: activeProof,
  }
}

export function evaluateTargetAuthority(params: {
  actorWorkspaceId: string
  target: TargetRecord | null
  verifications: readonly TargetVerificationRecord[]
  options?: TargetAuthorityOptions
}): TargetAuthorityDecision {
  const { actorWorkspaceId, target, verifications, options = {} } = params
  if (!target) {
    return { allowed: false, reason: 'target_not_found', target: null }
  }

  if (target.workspaceId !== actorWorkspaceId) {
    return { allowed: false, reason: 'forbidden_workspace', target: null }
  }

  const allowedOrigins = options.allowedShowcaseOrigins ?? getDefaultShowcaseOrigins()
  if (target.kind === 'synthetic_showcase') {
    return evaluateShowcaseTarget(target, allowedOrigins)
  }

  return evaluateExternalTarget(target, verifications, options.externalOnboardingEnabled === true)
}

/**
 * Fail-closed target authority policy guard enforcing workspace isolation,
 * pre-authorized demos/* showcase allowlisting, and external verification proofs.
 */
export class TargetAuthorityGuard {
  constructor(
    private readonly repository: TargetAuthorityRepository,
    private readonly options: TargetAuthorityOptions = {}
  ) {}

  async authorize(input: {
    actorWorkspaceId: string
    targetId: string
  }): Promise<TargetAuthorityDecision> {
    const target = await this.repository.findTargetById(input.targetId)
    if (!target) {
      return { allowed: false, reason: 'target_not_found', target: null }
    }
    if (target.workspaceId !== input.actorWorkspaceId) {
      return { allowed: false, reason: 'forbidden_workspace', target: null }
    }

    const verifications =
      target.kind === 'external_url'
        ? await this.repository.listVerificationsForTarget(target.id, target.workspaceId)
        : []

    return evaluateTargetAuthority({
      actorWorkspaceId: input.actorWorkspaceId,
      target,
      verifications,
      options: this.options,
    })
  }
}
