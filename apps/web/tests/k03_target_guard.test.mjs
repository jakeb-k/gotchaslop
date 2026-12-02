import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateTargetAuthority,
  getDefaultShowcaseOrigins,
  isAllowedShowcaseUrl,
  TargetAuthorityGuard,
} from '../build/app/targets/services/target_authority_guard.js'
import { isPgUniqueViolation } from '../build/app/exceptions/database_errors.js'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)
const webRoot = path.resolve(__dirname, '..')

function createMemoryRepository(targets, verifications = []) {
  return {
    async findTargetById(targetId) {
      return targets.find((target) => target.id === targetId) ?? null
    },
    async listVerificationsForTarget(targetId, workspaceId) {
      return verifications.filter(
        (item) => item.targetId === targetId && item.workspaceId === workspaceId
      )
    },
  }
}

describe('K03 TargetAuthorityGuard (SC-01 & SC-02)', () => {
  it('allows pre-authorized demos/* synthetic showcase target for its owning workspace', async () => {
    const repo = createMemoryRepository([
      {
        id: 'target-demo-1',
        workspaceId: 'workspace-a',
        url: 'http://demo-vibe-saas:4173',
        kind: 'synthetic_showcase',
        verificationStatus: 'pre_authorized',
        demoSlug: 'demos/vibe-saas-broken',
      },
    ])
    const guard = new TargetAuthorityGuard(repo)

    const decision = await guard.authorize({
      actorWorkspaceId: 'workspace-a',
      targetId: 'target-demo-1',
    })

    assert.equal(decision.allowed, true)
    assert.equal(decision.reason, 'pre_authorized_showcase')
    assert.equal(decision.target.id, 'target-demo-1')
  })

  it('rejects cross-workspace access when workspace-a requests workspace-b target', async () => {
    const repo = createMemoryRepository([
      {
        id: 'target-ws-b',
        workspaceId: 'workspace-b',
        url: 'http://demo-vibe-saas:4173',
        kind: 'synthetic_showcase',
        verificationStatus: 'pre_authorized',
        demoSlug: 'demos/vibe-saas-broken',
      },
    ])
    const guard = new TargetAuthorityGuard(repo, { externalOnboardingEnabled: true })

    const decision = await guard.authorize({
      actorWorkspaceId: 'workspace-a',
      targetId: 'target-ws-b',
    })

    assert.equal(decision.allowed, false)
    assert.equal(decision.reason, 'forbidden_workspace')
    assert.equal(decision.target, null)
  })

  it('fails closed on unverified external URLs even when external onboarding is enabled', async () => {
    const repo = createMemoryRepository([
      {
        id: 'target-ext-unverified',
        workspaceId: 'workspace-a',
        url: 'https://customer.example.com',
        kind: 'external_url',
        verificationStatus: 'unverified',
        demoSlug: null,
      },
    ])
    const guard = new TargetAuthorityGuard(repo, { externalOnboardingEnabled: true })

    const decision = await guard.authorize({
      actorWorkspaceId: 'workspace-a',
      targetId: 'target-ext-unverified',
    })

    assert.equal(decision.allowed, false)
    assert.equal(decision.reason, 'unverified_external_target')
  })

  it('fails closed on verified external URLs while G4 external onboarding is disabled', async () => {
    const repo = createMemoryRepository(
      [
        {
          id: 'target-ext-verified',
          workspaceId: 'workspace-a',
          url: 'https://customer.example.com',
          kind: 'external_url',
          verificationStatus: 'verified',
          demoSlug: null,
        },
      ],
      [
        {
          id: 'verif-1',
          targetId: 'target-ext-verified',
          workspaceId: 'workspace-a',
          method: 'well_known_file',
          status: 'verified',
          verifiedAt: '2026-12-01T00:00:00.000Z',
          revokedAt: null,
        },
      ]
    )
    const guard = new TargetAuthorityGuard(repo)

    const decision = await guard.authorize({
      actorWorkspaceId: 'workspace-a',
      targetId: 'target-ext-verified',
    })

    assert.equal(decision.allowed, false)
    assert.equal(decision.reason, 'external_onboarding_disabled')
  })

  it('allows verified external URLs only when an active proof exists and onboarding is enabled', async () => {
    const repo = createMemoryRepository(
      [
        {
          id: 'target-ext-verified',
          workspaceId: 'workspace-a',
          url: 'https://customer.example.com',
          kind: 'external_url',
          verificationStatus: 'verified',
          demoSlug: null,
        },
      ],
      [
        {
          id: 'verif-1',
          targetId: 'target-ext-verified',
          workspaceId: 'workspace-a',
          method: 'html_meta_tag',
          status: 'verified',
          verifiedAt: '2026-12-01T00:00:00.000Z',
          revokedAt: null,
        },
      ]
    )
    const guard = new TargetAuthorityGuard(repo, { externalOnboardingEnabled: true })

    const decision = await guard.authorize({
      actorWorkspaceId: 'workspace-a',
      targetId: 'target-ext-verified',
    })

    assert.equal(decision.allowed, true)
    assert.equal(decision.reason, 'verified_external_target')
    assert.equal(decision.activeVerification?.id, 'verif-1')
  })

  it('rejects external targets whose verification has been revoked', async () => {
    const repo = createMemoryRepository(
      [
        {
          id: 'target-ext-revoked',
          workspaceId: 'workspace-a',
          url: 'https://revoked.example.com',
          kind: 'external_url',
          verificationStatus: 'revoked',
          demoSlug: null,
        },
      ],
      [
        {
          id: 'verif-revoked',
          targetId: 'target-ext-revoked',
          workspaceId: 'workspace-a',
          method: 'well_known_file',
          status: 'revoked',
          verifiedAt: '2026-12-01T00:00:00.000Z',
          revokedAt: '2026-12-02T00:00:00.000Z',
        },
      ]
    )
    const guard = new TargetAuthorityGuard(repo, { externalOnboardingEnabled: true })

    const decision = await guard.authorize({
      actorWorkspaceId: 'workspace-a',
      targetId: 'target-ext-revoked',
    })

    assert.equal(decision.allowed, false)
    assert.equal(decision.reason, 'verification_revoked')
  })

  it('rejects synthetic showcase targets pointing to disallowed external origins', async () => {
    const repo = createMemoryRepository([
      {
        id: 'target-spoofed-demo',
        workspaceId: 'workspace-a',
        url: 'https://evil.example.com',
        kind: 'synthetic_showcase',
        verificationStatus: 'pre_authorized',
        demoSlug: 'demos/vibe-saas-broken',
      },
    ])
    const guard = new TargetAuthorityGuard(repo)

    const decision = await guard.authorize({
      actorWorkspaceId: 'workspace-a',
      targetId: 'target-spoofed-demo',
    })

    assert.equal(decision.allowed, false)
    assert.equal(decision.reason, 'invalid_showcase_target')
  })

  it('returns target_not_found when target does not exist', async () => {
    const guard = new TargetAuthorityGuard(createMemoryRepository([]))
    const decision = await guard.authorize({
      actorWorkspaceId: 'workspace-a',
      targetId: 'missing-id',
    })

    assert.equal(decision.allowed, false)
    assert.equal(decision.reason, 'target_not_found')
  })

  it('fails closed when target is verified and onboarding is enabled but verifications is empty', async () => {
    const repo = createMemoryRepository(
      [
        {
          id: 'target-verified-empty',
          workspaceId: 'workspace-a',
          url: 'https://customer.example.com',
          kind: 'external_url',
          verificationStatus: 'verified',
          demoSlug: null,
        },
      ],
      []
    )
    const guard = new TargetAuthorityGuard(repo, { externalOnboardingEnabled: true })

    const decision = await guard.authorize({
      actorWorkspaceId: 'workspace-a',
      targetId: 'target-verified-empty',
    })

    assert.equal(decision.allowed, false)
    assert.equal(decision.reason, 'unverified_external_target')
  })

  it('fails closed when target is verified but verifications only contain pending or failed proofs', async () => {
    for (const status of ['pending', 'failed']) {
      const repo = createMemoryRepository(
        [
          {
            id: `target-verified-${status}`,
            workspaceId: 'workspace-a',
            url: 'https://customer.example.com',
            kind: 'external_url',
            verificationStatus: 'verified',
            demoSlug: null,
          },
        ],
        [
          {
            id: `verif-${status}`,
            targetId: `target-verified-${status}`,
            workspaceId: 'workspace-a',
            method: 'well_known_file',
            status,
            verifiedAt: null,
            revokedAt: null,
          },
        ]
      )
      const guard = new TargetAuthorityGuard(repo, { externalOnboardingEnabled: true })

      const decision = await guard.authorize({
        actorWorkspaceId: 'workspace-a',
        targetId: `target-verified-${status}`,
      })

      assert.equal(decision.allowed, false)
      assert.equal(decision.reason, 'unverified_external_target')
    }
  })

  it('fails closed when target is verified but verification belongs to a different workspaceId', async () => {
    const target = {
      id: 'target-verified-other-ws',
      workspaceId: 'workspace-a',
      url: 'https://customer.example.com',
      kind: 'external_url',
      verificationStatus: 'verified',
      demoSlug: null,
    }
    const crossWorkspaceProof = {
      id: 'verif-other-ws',
      targetId: 'target-verified-other-ws',
      workspaceId: 'workspace-b',
      method: 'html_meta_tag',
      status: 'verified',
      verifiedAt: '2026-12-01T00:00:00.000Z',
      revokedAt: null,
    }

    const guard = new TargetAuthorityGuard(
      createMemoryRepository([target], [crossWorkspaceProof]),
      { externalOnboardingEnabled: true }
    )
    const guardDecision = await guard.authorize({
      actorWorkspaceId: 'workspace-a',
      targetId: target.id,
    })

    assert.equal(guardDecision.allowed, false)
    assert.equal(guardDecision.reason, 'unverified_external_target')

    const directDecision = evaluateTargetAuthority({
      actorWorkspaceId: 'workspace-a',
      target,
      verifications: [crossWorkspaceProof],
      options: { externalOnboardingEnabled: true },
    })

    assert.equal(directDecision.allowed, false)
    assert.equal(directDecision.reason, 'unverified_external_target')
  })

  it('fails closed when target is verified but proof has revokedAt !== null or status === revoked', async () => {
    const revokedProofVariants = [
      {
        id: 'verif-revoked-at-set',
        status: 'verified',
        revokedAt: '2026-12-02T00:00:00.000Z',
      },
      {
        id: 'verif-status-revoked',
        status: 'revoked',
        revokedAt: null,
      },
    ]

    for (const variant of revokedProofVariants) {
      const repo = createMemoryRepository(
        [
          {
            id: 'target-verified-revoked-proof',
            workspaceId: 'workspace-a',
            url: 'https://customer.example.com',
            kind: 'external_url',
            verificationStatus: 'verified',
            demoSlug: null,
          },
        ],
        [
          {
            id: variant.id,
            targetId: 'target-verified-revoked-proof',
            workspaceId: 'workspace-a',
            method: 'well_known_file',
            status: variant.status,
            verifiedAt: '2026-12-01T00:00:00.000Z',
            revokedAt: variant.revokedAt,
          },
        ]
      )
      const guard = new TargetAuthorityGuard(repo, { externalOnboardingEnabled: true })

      const decision = await guard.authorize({
        actorWorkspaceId: 'workspace-a',
        targetId: 'target-verified-revoked-proof',
      })

      assert.equal(decision.allowed, false)
      assert.equal(decision.reason, 'verification_revoked')
    }
  })

  it('restricts localhost showcase origins to non-production environments', () => {
    assert.deepEqual(getDefaultShowcaseOrigins('development'), [
      'http://demo-vibe-saas:4173',
      'http://localhost:4173',
      'http://127.0.0.1:4173',
    ])
    assert.deepEqual(getDefaultShowcaseOrigins('production'), ['http://demo-vibe-saas:4173'])

    const previousNodeEnv = process.env.NODE_ENV
    try {
      process.env.NODE_ENV = 'production'
      assert.equal(isAllowedShowcaseUrl('http://demo-vibe-saas:4173'), true)
      assert.equal(isAllowedShowcaseUrl('http://localhost:4173'), false)
      assert.equal(isAllowedShowcaseUrl('http://127.0.0.1:4173'), false)
    } finally {
      process.env.NODE_ENV = previousNodeEnv
    }
  })

  it('detects PostgreSQL unique constraint violations (23505) safely', () => {
    assert.equal(isPgUniqueViolation({ code: '23505' }), true)
    assert.equal(isPgUniqueViolation({ cause: { code: '23505' } }), true)
    assert.equal(isPgUniqueViolation({ code: '23503' }), false)
    assert.equal(isPgUniqueViolation(null), false)
  })
})

describe('K03 Canonical Schema Migrations & Limiter Exports', () => {
  it('defines all canonical Lucid tables and required indexes in timestamp order', () => {
    const migrationsDir = path.join(webRoot, 'database', 'migrations')
    const files = readdirSync(migrationsDir).filter((file) => file.endsWith('.ts')).sort()

    const requiredTables = [
      { table: 'workspaces', pattern: /\.integer\('owner_user_id'\)/ },
      { table: 'targets', pattern: /'synthetic_showcase',\s*'external_url'/ },
      { table: 'target_verifications', pattern: /'well_known_file',\s*'html_meta_tag',\s*'github_repo_binding'/ },
      { table: 'scan_executions', pattern: /predecessor_execution_id/ },
      { table: 'audit_jobs', pattern: /table\.index\(\['status',\s*'available_at'\]/ },
      { table: 'findings', pattern: /secret_fingerprint_hmac/ },
      { table: 'finding_dispositions', pattern: /'false_positive',\s*'not_applicable',\s*'needs_expert_review',\s*'withdrawn'/ },
      { table: 'secret_rotation_attestations', pattern: /table\.unique\(\['target_id',\s*'secret_fingerprint_hmac'\]/ },
      { table: 'artifact_refs', pattern: /storage_key/ },
      { table: 'remediation_plans', pattern: /proposed_tests/ },
      { table: 'deletion_events', pattern: /\.nullable\(\)[\s\S]*?\.onDelete\('SET NULL'\)/ },
    ]

    const combined = new Map()
    for (const file of files) {
      const content = readFileSync(path.join(migrationsDir, file), 'utf8')
      const match = content.match(/protected tableName = '([^']+)'/)
      if (match) {
        combined.set(match[1], content)
      }
    }

    assert.ok(combined.has('users'), 'Expected users migration')
    for (const req of requiredTables) {
      const content = combined.get(req.table)
      assert.ok(content, `Expected migration for canonical table ${req.table}`)
      assert.match(content, req.pattern, `Expected schema constraint/index in ${req.table}`)
    }
  })

  it('defines registerThrottle, loginThrottle, scanDispatchThrottle, and verificationThrottle in start/limiter.ts', () => {
    const limiterSource = readFileSync(path.join(webRoot, 'start', 'limiter.ts'), 'utf8')
    assert.match(limiterSource, /export const registerThrottle\b/)
    assert.match(limiterSource, /export const loginThrottle\b/)
    assert.match(limiterSource, /export const scanDispatchThrottle\b/)
    assert.match(limiterSource, /export const verificationThrottle\b/)
  })
})
