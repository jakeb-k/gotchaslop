import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { Redactor, computeSecretFingerprint } from '../dist/redactor/index.js'

describe('Redactor', () => {
  const redactor = new Redactor()
  const context = {
    targetId: 'target-demo-001',
    serverKey: 'test-hmac-server-key-32-bytes-minimum',
  }

  it('masks Stripe keys and JWTs while emitting deterministic keyed HMAC-SHA256 fingerprints', () => {
    const stripeSecret = 'sk_test_gotchaslop_1234567890abcdef'
    const jwtSecret =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.signaturePayload123456'

    const payload = {
      snippet: `const key = "${stripeSecret}"; const jwt = "${jwtSecret}";`,
      headers: {
        Authorization: 'Bearer superSecretBearerTokenValue12345',
        'Set-Cookie': 'session_id=abc123def456; HttpOnly',
      },
    }

    const first = redactor.redactPayload(payload, context)
    const second = redactor.redactPayload(payload, context)

    assert.equal(first.redactedCount, 4)
    assert.ok(!first.data.snippet.includes(stripeSecret))
    assert.ok(!first.data.snippet.includes(jwtSecret))
    assert.ok(!first.data.headers.Authorization.includes('superSecretBearerTokenValue12345'))
    assert.ok(!first.data.headers['Set-Cookie'].includes('abc123def456'))

    const expectedStripeFingerprint = computeSecretFingerprint(
      stripeSecret,
      context.targetId,
      context.serverKey
    )
    assert.equal(first.matches[0]?.fingerprintHmac, expectedStripeFingerprint)
    assert.deepEqual(first.matches, second.matches)
  })

  it('produces distinct fingerprints across different targetIds for the same secret', () => {
    const secret = 'sk_test_gotchaslop_1234567890abcdef'
    const fpA = computeSecretFingerprint(secret, 'target-a', context.serverKey)
    const fpB = computeSecretFingerprint(secret, 'target-b', context.serverKey)
    assert.notEqual(fpA, fpB)
  })

  it('does not double-redact combined env secret assignments and preserves exact HMAC fingerprints', () => {
    const jwtSecret =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.gotchaslop_synthetic_sig_not_a_real_key'
    const webhookSecret = 'whsec_gotchaslop_synthetic_demo_000000000000'
    const envBlock = [
      `SUPABASE_SERVICE_ROLE_KEY=${jwtSecret}`,
      `STRIPE_WEBHOOK_SECRET=${webhookSecret}`,
    ].join('\n')

    const result = redactor.redactString(envBlock, context)
    assert.equal(result.matches.length, 2)
    assert.ok(!result.text.includes(jwtSecret))
    assert.ok(!result.text.includes(webhookSecret))
    assert.equal(
      result.matches[0]?.fingerprintHmac,
      computeSecretFingerprint(webhookSecret, context.targetId, context.serverKey)
    )
    assert.equal(
      result.matches[1]?.fingerprintHmac,
      computeSecretFingerprint(jwtSecret, context.targetId, context.serverKey)
    )
  })

  it('redacts Set-Cookie arrays in headers', () => {
    const payload = {
      headers: {
        'Set-Cookie': ['gs_demo_session=secret_cookie_1; Path=/', 'csrf=secret_cookie_2; Path=/'],
      },
    }
    const result = redactor.redactPayload(payload, context)
    assert.equal(result.redactedCount, 2)
    assert.ok(!result.data.headers['Set-Cookie'][0].includes('secret_cookie_1'))
    assert.ok(!result.data.headers['Set-Cookie'][1].includes('secret_cookie_2'))
  })
})
