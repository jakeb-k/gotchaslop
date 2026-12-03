import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { Redactor, computeSecretFingerprint, maskSecret } from '../dist/redactor/index.js'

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

  it('caps maskSecret prefix exposure to at most 6 characters', () => {
    const longSecret = 'sk_live_very_long_secret_value_1234567890'
    const masked = maskSecret(longSecret)
    const markerIndex = masked.indexOf('***[REDACTED]')
    assert.ok(markerIndex > 0 && markerIndex <= 6, `Expected prefix <= 6 chars, got ${markerIndex}`)
    assert.equal(masked, 'sk_liv***[REDACTED]')
    assert.equal(maskSecret('short'), '***[REDACTED]')
  })

  it('scrubs NormalizedCookie values, sensitive keys (password/accessToken), PEM keys, URL userinfo, and inline cookie headers', () => {
    const cookieVal = 'session_cookie_secret_987654321'
    const passwordVal = 'hunter2_super_secret_pw'
    const accessTokenVal = 'tok_access_value_abc123def456'
    const urlPassVal = 'url_pass_secret_777'
    const inlineCookieVal = 'sid=inline_secret_cookie_888; HttpOnly'
    const pemKey = [
      '-----BEGIN RSA PRIVATE KEY-----',
      'MIIBOgIBAAJBALeFakeSyntheticKeyMaterialForUnitTestOnly0123456789',
      '-----END RSA PRIVATE KEY-----',
    ].join('\n')

    const evidencePayload = {
      status: 'ok',
      targetUrl: `https://svc_user:${urlPassVal}@example.com/callback`,
      cookies: [
        {
          name: 'gs_session',
          value: cookieVal,
          domain: 'example.com',
          path: '/',
          httpOnly: true,
          secure: true,
          sameSite: 'Lax',
        },
        {
          name: 'empty_cookie',
          value: '',
          domain: 'example.com',
          path: '/',
          httpOnly: false,
          secure: false,
          sameSite: 'Lax',
        },
      ],
      authSnapshot: {
        password: passwordVal,
        accessToken: accessTokenVal,
        'x-auth-token': ['array_secret_token_111'],
      },
      rawLog: [
        `Connecting to https://deploy:${urlPassVal}@api.example.com/v1`,
        `Cookie: ${inlineCookieVal}`,
        `Key:\n${pemKey}`,
      ].join('\n'),
    }

    const res = redactor.redactPayload(evidencePayload, context)
    assert.equal(res.data.cookies[0].name, 'gs_session')
    assert.equal(res.data.cookies[0].value, maskSecret(cookieVal))
    assert.equal(res.data.cookies[1].value, '')
    assert.equal(res.data.authSnapshot.password, maskSecret(passwordVal))
    assert.equal(res.data.authSnapshot.accessToken, maskSecret(accessTokenVal))
    assert.equal(res.data.authSnapshot['x-auth-token'][0], maskSecret('array_secret_token_111'))

    assert.ok(!res.data.targetUrl.includes(urlPassVal))
    assert.ok(res.data.targetUrl.includes('https://svc_user:'))
    assert.ok(!res.data.rawLog.includes(urlPassVal))
    assert.ok(!res.data.rawLog.includes(inlineCookieVal))
    assert.ok(!res.data.rawLog.includes('MIIBOgIBAAJBALeFakeSyntheticKeyMaterialForUnitTestOnly'))

    const expectedCookieMatch = res.matches.find((m) => m.kind === 'cookie_value')
    assert.equal(
      expectedCookieMatch?.fingerprintHmac,
      computeSecretFingerprint(cookieVal, context.targetId, context.serverKey)
    )
    const expectedPemMatch = res.matches.find((m) => m.kind === 'pem_private_key')
    assert.equal(
      expectedPemMatch?.fingerprintHmac,
      computeSecretFingerprint(pemKey, context.targetId, context.serverKey)
    )
    const expectedUrlMatches = res.matches.filter((m) => m.kind === 'url_userinfo_credential')
    assert.equal(expectedUrlMatches.length, 2)
    assert.equal(
      expectedUrlMatches[0]?.fingerprintHmac,
      computeSecretFingerprint(urlPassVal, context.targetId, context.serverKey)
    )
    const expectedPasswordMatch = res.matches.find((m) => m.kind === 'field_password')
    assert.equal(
      expectedPasswordMatch?.fingerprintHmac,
      computeSecretFingerprint(passwordVal, context.targetId, context.serverKey)
    )
    const expectedTokenMatch = res.matches.find((m) => m.kind === 'field_accesstoken')
    assert.equal(
      expectedTokenMatch?.fingerprintHmac,
      computeSecretFingerprint(accessTokenVal, context.targetId, context.serverKey)
    )
  })

  it('scrubs auth_token, id_token, session_token, and session_id keys in JSON and storage payloads', () => {
    const authTokenVal = 'auth_tok_secret_value_abc123'
    const idTokenVal = 'id_tok_secret_value_def456'
    const sessionTokenVal = 'sess_tok_secret_value_ghi789'
    const sessionIdVal = 'sess_id_secret_value_jkl012'

    const storagePayload = {
      localStorage: {
        auth_token: authTokenVal,
        id_token: idTokenVal,
        session_token: sessionTokenVal,
        session_id: sessionIdVal,
        theme: 'dark',
      },
      jsonBody: {
        authToken: authTokenVal,
        sessionId: sessionIdVal,
      },
    }

    const res = redactor.redactPayload(storagePayload, context)
    assert.equal(res.redactedCount, 6)
    assert.equal(res.data.localStorage.auth_token, maskSecret(authTokenVal))
    assert.equal(res.data.localStorage.id_token, maskSecret(idTokenVal))
    assert.equal(res.data.localStorage.session_token, maskSecret(sessionTokenVal))
    assert.equal(res.data.localStorage.session_id, maskSecret(sessionIdVal))
    assert.equal(res.data.localStorage.theme, 'dark')
    assert.equal(res.data.jsonBody.authToken, maskSecret(authTokenVal))
    assert.equal(res.data.jsonBody.sessionId, maskSecret(sessionIdVal))

    const serialized = JSON.stringify(res.data)
    for (const raw of [authTokenVal, idTokenVal, sessionTokenVal, sessionIdVal]) {
      assert.equal(serialized.includes(raw), false)
    }

    const authMatch = res.matches.find((m) => m.kind === 'field_auth_token')
    assert.equal(
      authMatch?.fingerprintHmac,
      computeSecretFingerprint(authTokenVal, context.targetId, context.serverKey)
    )
    const sessionIdMatch = res.matches.find((m) => m.kind === 'field_session_id')
    assert.equal(
      sessionIdMatch?.fingerprintHmac,
      computeSecretFingerprint(sessionIdVal, context.targetId, context.serverKey)
    )
  })
})
