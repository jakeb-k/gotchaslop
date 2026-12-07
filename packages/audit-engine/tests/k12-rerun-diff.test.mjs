import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { computeRerunDiff } from '../dist/index.js'

describe('K12 computeRerunDiff (C09, K12)', () => {
  it('classifies resolved, persisting, regressed, and rotationRequired deterministically', () => {
    const secretPrev = {
      id: 'db-uuid-1',
      ruleId: 'repo-tracked-env-secrets',
      classification: 'observed_fact',
      severity: 'critical',
      title: 'Tracked .env secrets',
      location: '.env',
      secretFingerprintHmac: 'a'.repeat(64),
      redactedEvidence: {
        findingKey: 'repo-tracked-env-secrets:abc',
        location: '.env',
        secretFingerprints: ['a'.repeat(64)],
      },
    }
    const fontPrev = {
      id: 'repo-dynamic-google-fonts:def',
      rule: { id: 'repo-dynamic-google-fonts' },
      classification: 'observed_fact',
      severity: 'medium',
      title: 'Dynamic Google Fonts',
      location: 'index.html',
    }
    const headerStillPresent = {
      id: 'db-uuid-2',
      ruleId: 'repo-missing-safe-security-headers',
      classification: 'observed_fact',
      severity: 'medium',
      title: 'Missing headers',
      location: 'vercel.json',
    }
    const newFlaw = {
      id: 'repo-firebase-open-rules:999',
      rule: { id: 'repo-firebase-open-rules' },
      classification: 'observed_fact',
      severity: 'critical',
      title: 'Open Firestore rules',
      location: 'firestore.rules',
    }
    const notAssessedNotice = {
      id: 'au-repo-not-assessed:001',
      rule: { id: 'au-repo-not-assessed' },
      classification: 'not_assessed',
      severity: 'info',
      title: 'Repo not assessed',
    }

    // Identical inputs -> deterministic match
    const unchanged = computeRerunDiff({
      predecessorFindings: [secretPrev, fontPrev, headerStillPresent],
      currentFindings: [secretPrev, fontPrev, headerStillPresent],
    })
    assert.equal(unchanged.isDeterministicMatch, true)
    assert.equal(unchanged.resolvedCount, 0)
    assert.equal(unchanged.regressedCount, 0)
    assert.equal(unchanged.persistingCount, 3)
    assert.equal(unchanged.rotationRequiredCount, 1)

    // Fix PR removed .env & fonts, left headers, introduced new flaw, and NO attestation yet
    const beforeAttest = computeRerunDiff({
      predecessorFindings: [secretPrev, fontPrev, headerStillPresent],
      currentFindings: [headerStillPresent, newFlaw, notAssessedNotice],
      attestedFingerprints: new Set(),
    })
    assert.equal(beforeAttest.isDeterministicMatch, false)
    assert.equal(beforeAttest.resolvedCount, 1)
    assert.equal(beforeAttest.resolved[0]?.ruleId, 'repo-dynamic-google-fonts')
    assert.equal(beforeAttest.persistingCount, 1)
    assert.equal(beforeAttest.regressedCount, 1)
    assert.equal(beforeAttest.regressed[0]?.ruleId, 'repo-firebase-open-rules')
    assert.equal(beforeAttest.rotationRequiredCount, 1)
    assert.equal(beforeAttest.rotationRequired[0]?.ruleId, 'repo-tracked-env-secrets')

    // After attestation -> .env moves into resolved
    const afterAttest = computeRerunDiff({
      predecessorFindings: [secretPrev, fontPrev, headerStillPresent],
      currentFindings: [headerStillPresent],
      attestedFingerprints: ['a'.repeat(64)],
    })
    assert.equal(afterAttest.rotationRequiredCount, 0)
    assert.equal(afterAttest.resolvedCount, 2)
    assert.equal(afterAttest.regressedCount, 0)
  })

  it('keeps multi-fingerprint findings in rotationRequired when only partially attested', () => {
    const fpOne = '1'.repeat(64)
    const fpTwo = '2'.repeat(64)
    const multiSecretPrev = {
      id: 'db-uuid-multi',
      ruleId: 'repo-tracked-env-secrets',
      classification: 'observed_fact',
      severity: 'critical',
      title: 'Multiple tracked .env secrets',
      location: '.env',
      secretFingerprintHmac: fpOne,
      redactedEvidence: {
        findingKey: 'repo-tracked-env-secrets:multi',
        location: '.env',
        secretFingerprints: [fpOne, fpTwo],
      },
    }

    // Secret removed from current scan, only fpOne attested -> must remain in rotationRequired
    const partialAttest = computeRerunDiff({
      predecessorFindings: [multiSecretPrev],
      currentFindings: [],
      attestedFingerprints: new Set([fpOne]),
    })
    assert.equal(partialAttest.rotationRequiredCount, 1)
    assert.equal(partialAttest.resolvedCount, 0)
    assert.equal(partialAttest.rotationRequired[0]?.rotationAttested, false)
    assert.deepEqual(partialAttest.rotationRequired[0]?.secretFingerprints, [fpOne, fpTwo])

    // Both fpOne and fpTwo attested -> moves into resolved
    const fullAttest = computeRerunDiff({
      predecessorFindings: [multiSecretPrev],
      currentFindings: [],
      attestedFingerprints: new Set([fpOne, fpTwo]),
    })
    assert.equal(fullAttest.rotationRequiredCount, 0)
    assert.equal(fullAttest.resolvedCount, 1)
    assert.equal(fullAttest.resolved[0]?.rotationAttested, true)
  })
})
