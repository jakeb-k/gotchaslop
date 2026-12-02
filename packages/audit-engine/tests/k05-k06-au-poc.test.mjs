import assert from 'node:assert/strict'
import { after, before, describe, it } from 'node:test'
import {
  SYNTHETIC_NEXT_PUBLIC_SECRET,
  SYNTHETIC_STRIPE_KEY,
  SYNTHETIC_SUPABASE_SERVICE_ROLE_JWT,
  SYNTHETIC_USER_EMAIL,
  createShowcaseServer,
} from '../../../demos/vibe-saas-broken/dist/server/app.js'
import { collectUrl, emptyEvidence } from '../dist/collector/index.js'
import {
  SsrfProxyServer,
  safeFetch,
  signHarnessAllowlistToken,
} from '../dist/network-guard/index.js'
import { computeSecretFingerprint } from '../dist/redactor/index.js'
import {
  BANNED_LEGAL_FINALITY_PATTERNS,
  assertNoBannedLegalFinalityWording,
  spamActRule,
  storageCookieRule,
} from '../dist/rules/au-poc/index.js'
import { runAuPocAudit } from '../dist/runner/index.js'

const HARNESS_SECRET = 'gotchaslop-k05-k06-harness-secret-2026-32plus'
const DEMO_HOST = 'vibe-saas-broken.gotchaslop.test'
const TARGET_ID = 'target-vibe-saas-broken'
const REDACTION_SERVER_KEY = 'gotchaslop-redaction-server-key-32bytes-min'

describe('K05 & K06 — AU Federal POC rule pack & deterministic runner', () => {
  let demoServer
  let demoPort

  before(async () => {
    demoServer = createShowcaseServer()
    await new Promise((resolve, reject) => {
      demoServer.once('error', reject)
      demoServer.listen(0, '127.0.0.1', () => {
        demoServer.removeListener('error', reject)
        resolve()
      })
    })
    const addr = demoServer.address()
    if (!addr || typeof addr === 'string') {
      throw new Error('Failed to bind demo showcase server on ephemeral port')
    }
    demoPort = addr.port
  })

  after(async () => {
    demoServer?.closeAllConnections?.()
    await new Promise((resolve) => demoServer.close(() => resolve()))
  })

  it('fires all 6 AU POC rules on demos/vibe-saas-broken with zero raw secrets and byte-identical determinism', async () => {
    const token = signHarnessAllowlistToken(
      [{ host: DEMO_HOST, ip: '127.0.0.1', port: demoPort, expiresAt: Date.now() + 120_000 }],
      HARNESS_SECRET
    )
    const dnsLookup = async (hostname) => {
      if (hostname === DEMO_HOST) return [{ address: '127.0.0.1', family: 4 }]
      throw new Error(`Offline test DNS stub blocked external lookup for ${hostname}`)
    }

    const proxy = new SsrfProxyServer({
      dnsLookup,
      harnessToken: token,
      harnessSecret: HARNESS_SECRET,
      connectTimeoutMs: 2_000,
      requestTimeoutMs: 3_000,
    })
    await proxy.start()

    try {
      const targetUrl = `http://${DEMO_HOST}:${demoPort}/`
      const privacyRes = await safeFetch(`http://${DEMO_HOST}:${demoPort}/privacy`, {
        resolverContext: proxy.getResolverContext(),
      })
      assert.equal(privacyRes.status, 404)

      const evidence1 = await collectUrl(targetUrl, { proxy, navigationTimeoutMs: 10_000 })
      const evidence2 = await collectUrl(targetUrl, { proxy, navigationTimeoutMs: 10_000 })
      assert.equal(evidence1.status, 'ok')
      assert.equal(evidence2.status, 'ok')

      const result1 = runAuPocAudit({
        evidence: evidence1,
        targetId: TARGET_ID,
        serverKey: REDACTION_SERVER_KEY,
        privacyPageStatus: privacyRes.status,
        repoConnected: false,
      })
      const result2 = runAuPocAudit({
        evidence: evidence2,
        targetId: TARGET_ID,
        serverKey: REDACTION_SERVER_KEY,
        privacyPageStatus: privacyRes.status,
        repoConnected: false,
      })

      assert.equal(result1.status, 'completed')
      assert.equal(result1.jurisdiction, 'AU')
      assert.equal(result1.findings.length, 6)

      const json1 = JSON.stringify(result1, null, 2)
      const json2 = JSON.stringify(result2, null, 2)
      assert.equal(json1, json2, 'Two consecutive AU POC runs must produce byte-identical JSON')

      const byRule = new Map(result1.findings.map((f) => [f.rule.id, f]))

      // 1. Client secret & source map rule
      const secretFinding = byRule.get('au-sec-client-secret-leak')
      assert.ok(secretFinding)
      assert.equal(secretFinding.classification, 'observed_fact')
      assert.equal(secretFinding.severity, 'critical')
      assert.ok(secretFinding.secretFingerprintHmac)
      assert.ok(secretFinding.secretFingerprints?.includes(
        computeSecretFingerprint(SYNTHETIC_STRIPE_KEY, TARGET_ID, REDACTION_SERVER_KEY)
      ))
      assert.ok(secretFinding.secretFingerprints?.includes(
        computeSecretFingerprint(SYNTHETIC_NEXT_PUBLIC_SECRET, TARGET_ID, REDACTION_SERVER_KEY)
      ))
      assert.ok(secretFinding.secretFingerprints?.includes(
        computeSecretFingerprint(SYNTHETIC_SUPABASE_SERVICE_ROLE_JWT, TARGET_ID, REDACTION_SERVER_KEY)
      ))

      // 2. Storage & cookie hygiene rule
      const storageFinding = byRule.get('au-sec-storage-cookie-hygiene')
      assert.ok(storageFinding)
      assert.equal(storageFinding.classification, 'observed_fact')
      assert.equal(storageFinding.severity, 'high')
      assert.match(storageFinding.summary, /zero turnover threshold/i)
      assert.match(storageFinding.summary, /privacy-tort/i)
      assert.ok(storageFinding.secretFingerprintHmac)

      // 3. Tracker & privacy disclosure rule (APP 1 & APP 8 with AUD $3M qualification)
      const trackerFinding = byRule.get('au-priv-third-party-trackers-app1-app8')
      assert.ok(trackerFinding)
      assert.equal(trackerFinding.classification, 'conditional_signal')
      assert.equal(trackerFinding.severity, 'medium')
      assert.match(trackerFinding.summary, /AUD \$3M/)
      assert.match(trackerFinding.summary, /APP 1/)
      assert.match(trackerFinding.summary, /APP 8/)
      assert.match(trackerFinding.rule.evidenceBoundary, /AUD \$3M/)
      assert.ok(trackerFinding.rule.exclusions.some((e) => /AUD \$3M/.test(e)))

      // 4. ACL claims & refund/auto-renewal cues
      const aclFinding = byRule.get('au-acl-misleading-ai-refund-cues')
      assert.ok(aclFinding)
      assert.equal(aclFinding.classification, 'observed_fact')
      assert.equal(aclFinding.severity, 'high')
      assert.match(aclFinding.evidenceSnippet, /100% Guaranteed/i)
      assert.match(aclFinding.evidenceSnippet, /no refunds under any circumstances/i)

      // 5. Spam Act 2003 strictly cannot_determine
      const spamFinding = byRule.get('au-spam-act-electronic-messaging')
      assert.ok(spamFinding)
      assert.equal(spamFinding.classification, 'cannot_determine')
      assert.equal(spamFinding.severity, 'info')
      assert.equal(spamFinding.redactedEvidence.signupEmailFormObserved, true)

      // 6. Repo checks not assessed
      const repoFinding = byRule.get('au-repo-checks-not-assessed')
      assert.ok(repoFinding)
      assert.equal(repoFinding.classification, 'not_assessed')
      assert.equal(repoFinding.severity, 'info')
      assert.match(repoFinding.summary, /Supabase RLS/)
      assert.match(repoFinding.summary, /\.env/)
      assert.match(repoFinding.summary, /Stripe webhook/)

      // Verify RuleMetadata completeness & wording guard on every finding
      for (const finding of result1.findings) {
        assert.ok(finding.rule.id)
        assert.ok(finding.rule.version)
        assert.ok(finding.rule.sourceCitation)
        assert.ok(finding.rule.sourceEffectiveDate)
        assert.equal(finding.rule.jurisdiction, 'AU')
        assert.ok(Array.isArray(finding.rule.exclusions) && finding.rule.exclusions.length > 0)
        assert.ok(finding.rule.evidenceBoundary)
      }
      assertNoBannedLegalFinalityWording(result1.findings)

      // Verify ZERO raw secrets or PII appear anywhere in serialized output
      const forbiddenRawLiterals = [
        SYNTHETIC_STRIPE_KEY,
        SYNTHETIC_NEXT_PUBLIC_SECRET,
        SYNTHETIC_SUPABASE_SERVICE_ROLE_JWT,
        'gotchaslop_synthetic_sig_not_a_real_key',
        'gotchaslop_synthetic_session_001',
        SYNTHETIC_USER_EMAIL,
      ]
      for (const rawSecret of forbiddenRawLiterals) {
        assert.equal(
          json1.includes(rawSecret),
          false,
          `Serialized audit result must never contain raw secret/PII "${rawSecret}"`
        )
      }
    } finally {
      await proxy.stop()
    }
  })

  it('rejects banned legal-finality wording in title, summary, or evidenceBoundary', () => {
    assert.ok(BANNED_LEGAL_FINALITY_PATTERNS.length >= 8)

    const validBase = {
      id: 'test:1',
      title: 'Observed missing disclosure link',
      summary: 'No visible privacy link was observed.',
      rule: {
        id: 'test-rule',
        evidenceBoundary: 'Inspects rendered DOM only.',
      },
    }
    assert.doesNotThrow(() => assertNoBannedLegalFinalityWording([validBase]))

    assert.throws(
      () =>
        assertNoBannedLegalFinalityWording([
          { ...validBase, title: 'This site is illegal under AU law' },
        ]),
      /Banned legal-finality wording/
    )
    assert.throws(
      () =>
        assertNoBannedLegalFinalityWording([
          { ...validBase, summary: 'The application is compliant with all rules.' },
        ]),
      /Banned legal-finality wording/
    )
    assert.throws(
      () =>
        assertNoBannedLegalFinalityWording([
          {
            ...validBase,
            rule: { id: 'test-rule', evidenceBoundary: 'Certified safe and non-compliant.' },
          },
        ]),
      /Banned legal-finality wording/
    )
  })

  it('short-circuits cleanly on incomplete_blocked_by_control and failed collector states', () => {
    const blockedEvidence = emptyEvidence('https://example.com', 'incomplete_blocked_by_control', {
      controlReason: 'captcha_challenge',
    })
    const blockedResult = runAuPocAudit({
      evidence: blockedEvidence,
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
    })
    assert.deepEqual(blockedResult, {
      status: 'incomplete_blocked_by_control',
      jurisdiction: 'AU',
      controlReason: 'captcha_challenge',
      findings: [],
    })

    const ssrfEvidence = emptyEvidence('http://127.0.0.1:8080', 'blocked_by_ssrf', {
      errorMessage: 'Loopback blocked',
    })
    const ssrfResult = runAuPocAudit({
      evidence: ssrfEvidence,
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
    })
    assert.equal(ssrfResult.status, 'failed_recoverable')
    assert.equal(ssrfResult.findings.length, 0)
    assert.match(ssrfResult.errorMessage ?? '', /Loopback blocked/)
  })

  it('handles clean pages, connected repos, and validates redaction inputs', () => {
    const cleanEvidence = emptyEvidence('https://clean.example.com', 'ok', {
      finalUrl: 'https://clean.example.com/',
      statusCode: 200,
      responseHeaders: {
        'set-cookie': 'sid=abc; HttpOnly; Secure; SameSite=Strict',
      },
      renderedHtml: '<html><body><a href="/privacy">Privacy</a><p>Hello world</p></body></html>',
      domText: 'Privacy Hello world',
      localStorage: { theme: 'dark' },
      sessionStorage: { step: '1' },
      cookies: [
        {
          name: 'sid',
          value: 'abc123',
          domain: 'clean.example.com',
          path: '/',
          httpOnly: true,
          secure: true,
          sameSite: 'Strict',
        },
      ],
    })

    const cleanResult = runAuPocAudit({
      evidence: cleanEvidence,
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
      privacyPageStatus: 200,
      repoConnected: true,
    })

    assert.equal(cleanResult.status, 'completed')
    assert.equal(cleanResult.findings.length, 1)
    assert.equal(cleanResult.findings[0]?.rule.id, 'au-spam-act-electronic-messaging')
    assert.equal(cleanResult.findings[0]?.classification, 'cannot_determine')
    assert.equal(cleanResult.findings[0]?.redactedEvidence.signupEmailFormObserved, false)

    assert.throws(
      () =>
        runAuPocAudit({
          evidence: cleanEvidence,
          targetId: '',
          serverKey: REDACTION_SERVER_KEY,
        }),
      /targetId/
    )
    assert.throws(
      () =>
        runAuPocAudit({
          evidence: cleanEvidence,
          targetId: TARGET_ID,
          serverKey: '',
        }),
      /serverKey/
    )
  })

  it('triggers trackerPrivacyRule when privacyPageStatus is omitted and /privacy link is absent, and suppresses it when /privacy link is present', () => {
    const baseThirdParty = [
      {
        url: 'https://fonts.googleapis.com/css2?family=Inter',
        resourceType: 'stylesheet',
        method: 'GET',
        status: 200,
      },
    ]

    const withoutPrivacyLink = emptyEvidence('https://example.com', 'ok', {
      finalUrl: 'https://example.com/',
      renderedHtml: '<html><body><h1>No privacy link</h1></body></html>',
      thirdPartyRequests: baseThirdParty,
    })
    const resWithout = runAuPocAudit({
      evidence: withoutPrivacyLink,
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
      repoConnected: true,
    })
    assert.ok(
      resWithout.findings.some((f) => f.rule.id === 'au-priv-third-party-trackers-app1-app8')
    )

    const withPrivacyLink = emptyEvidence('https://example.com', 'ok', {
      finalUrl: 'https://example.com/',
      renderedHtml: '<html><body><a href="/privacy">Privacy Policy</a></body></html>',
      thirdPartyRequests: baseThirdParty,
    })
    const resWith = runAuPocAudit({
      evidence: withPrivacyLink,
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
      privacyPageStatus: 200,
      repoConnected: true,
    })
    assert.equal(
      resWith.findings.some((f) => f.rule.id === 'au-priv-third-party-trackers-app1-app8'),
      false
    )
  })

  it('runAuPocAudit throws when any rule emits banned legal-finality wording in title, summary, evidenceBoundary, sourceCitation, or exclusions', () => {
    const cleanEvidence = emptyEvidence('https://example.com', 'ok')
    const baseRuleMeta = {
      id: 'mock-wording-rule',
      version: '1.0.0',
      sourceCitation: 'Privacy Act 1988 (Cth)',
      sourceEffectiveDate: '2026-01-01',
      jurisdiction: 'AU',
      exclusions: ['Observation only.'],
      evidenceBoundary: 'Inspects rendered DOM only.',
    }

    const createMockRule = (overrides = {}) => {
      const ruleMeta = { ...baseRuleMeta, ...(overrides.rule ?? {}) }
      return {
        metadata: ruleMeta,
        evaluate() {
          return [
            {
              id: 'mock-wording-rule:1',
              rule: ruleMeta,
              classification: 'observed_fact',
              severity: 'info',
              title: overrides.title ?? 'Observed page disclosure',
              summary: overrides.summary ?? 'Observed a public disclosure link.',
              evidenceSnippet: 'disclosure link observed',
              location: 'https://example.com/',
              confidenceLevel: 'high_deterministic_ast',
              regressionRiskTier: 'low_deterministic',
              redactedEvidence: {},
              secretFingerprintHmac: null,
            },
          ]
        },
      }
    }

    assert.doesNotThrow(() =>
      runAuPocAudit({
        evidence: cleanEvidence,
        targetId: TARGET_ID,
        serverKey: REDACTION_SERVER_KEY,
        rules: [createMockRule()],
      })
    )

    const cases = [
      { field: 'title', overrides: { title: 'This endpoint is illegal under AU law' } },
      { field: 'summary', overrides: { summary: 'The site is confirmed compliant.' } },
      {
        field: 'evidenceBoundary',
        overrides: { rule: { evidenceBoundary: 'Certified safe and non-compliant.' } },
      },
      {
        field: 'sourceCitation',
        overrides: { rule: { sourceCitation: 'Unlawful Conduct Reference Guide' } },
      },
      {
        field: 'exclusions',
        overrides: {
          rule: {
            exclusions: ['Valid exclusion', 'Never breaches the law when disclosed'],
          },
        },
      },
    ]

    for (const testCase of cases) {
      assert.throws(
        () =>
          runAuPocAudit({
            evidence: cleanEvidence,
            targetId: TARGET_ID,
            serverKey: REDACTION_SERVER_KEY,
            rules: [createMockRule(testCase.overrides)],
          }),
        new RegExp(`Banned legal-finality wording.*field "${testCase.field}"`),
        `Expected runAuPocAudit to reject banned wording in ${testCase.field}`
      )
    }
  })

  it('runAuPocAudit scrubs raw secrets and URL userinfo across location, title, summary, evidenceSnippet, and redactedEvidence and preserves HMAC fingerprints', () => {
    const jwtToken =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.mockTokenSig123456'
    const urlSecret = 'supersecret'
    const titleSecret = 'sk_test_mock_title_secret_123456'
    const summarySecret = 'whsec_mock_summary_secret_123456'
    const snippetSecret = 'AKIAIOSFODNN7EXAMPLE'
    const payloadSecret = 'ghp_1234567890abcdefghij123456'
    const locationUrl = `https://admin:${urlSecret}@example.com/?token=${jwtToken}`

    const dirtyRuleMeta = {
      id: 'mock-secret-leak-rule',
      version: '1.0.0',
      sourceCitation: 'OWASP Secrets Management Cheat Sheet',
      sourceEffectiveDate: '2026-01-01',
      jurisdiction: 'AU',
      exclusions: ['Synthetic mock rule for runner scrubbing verification.'],
      evidenceBoundary: 'Inspects rendered artifacts only.',
    }

    const dirtyMockRule = {
      metadata: dirtyRuleMeta,
      evaluate() {
        return [
          {
            id: 'mock-secret-leak-rule:1',
            rule: dirtyRuleMeta,
            classification: 'observed_fact',
            severity: 'critical',
            title: `Leaked key ${titleSecret} observed`,
            summary: `Webhook secret ${summarySecret} exposed in bundle`,
            evidenceSnippet: `AWS key ${snippetSecret} found in script`,
            location: locationUrl,
            confidenceLevel: 'high_deterministic_ast',
            regressionRiskTier: 'high_draft_manual',
            redactedEvidence: {
              nested: {
                githubToken: payloadSecret,
                callbackUrl: locationUrl,
              },
            },
            secretFingerprintHmac: null,
          },
        ]
      },
    }

    const evidenceWithSecretUrl = emptyEvidence(locationUrl, 'ok', {
      finalUrl: locationUrl,
      renderedHtml: '<html><body><p>Hello</p></body></html>',
    })

    const result = runAuPocAudit({
      evidence: evidenceWithSecretUrl,
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
      rules: [dirtyMockRule, spamActRule],
    })

    assert.equal(result.findings.length, 2)
    const serialized = JSON.stringify(result)
    const rawSecrets = [
      urlSecret,
      jwtToken,
      titleSecret,
      summarySecret,
      snippetSecret,
      payloadSecret,
    ]
    for (const raw of rawSecrets) {
      assert.equal(
        serialized.includes(raw),
        false,
        `Runner output must not contain raw secret "${raw}"`
      )
    }

    const mockFinding = result.findings.find((f) => f.rule.id === 'mock-secret-leak-rule')
    assert.ok(mockFinding)
    assert.ok(mockFinding.location?.includes('https://admin:'))
    assert.ok(mockFinding.location?.includes('***[REDACTED]'))
    assert.ok(mockFinding.secretFingerprintHmac)
    for (const raw of rawSecrets) {
      const expectedFp = computeSecretFingerprint(raw, TARGET_ID, REDACTION_SERVER_KEY)
      assert.ok(
        mockFinding.secretFingerprints?.includes(expectedFp),
        `Expected secretFingerprints to include HMAC for secret`
      )
    }
    assert.equal(mockFinding.secretFingerprintHmac, mockFinding.secretFingerprints?.[0])

    // Verify buildRedactedFinding itself also scrubs params.location and merges its fingerprints
    const spamFinding = result.findings.find((f) => f.rule.id === 'au-spam-act-electronic-messaging')
    assert.ok(spamFinding)
    assert.ok(spamFinding.location?.includes('***[REDACTED]'))
    assert.ok(
      spamFinding.secretFingerprints?.includes(
        computeSecretFingerprint(urlSecret, TARGET_ID, REDACTION_SERVER_KEY)
      )
    )
    assert.ok(
      spamFinding.secretFingerprints?.includes(
        computeSecretFingerprint(jwtToken, TARGET_ID, REDACTION_SERVER_KEY)
      )
    )
  })

  it('storageCookieRule handles short cookie values (lang=en, v=1) without corrupting unrelated words or triggering inline_cookie_header regex', () => {
    const evidence = emptyEvidence('https://client.example.com/', 'ok', {
      finalUrl: 'https://client.example.com/',
      cookies: [
        {
          name: 'lang',
          value: 'en',
          domain: 'client.session.example',
          path: '/v1',
          httpOnly: false,
          secure: false,
          sameSite: 'None',
        },
        {
          name: 'v',
          value: '1',
          domain: 'client.session.example',
          path: '/1',
          httpOnly: false,
          secure: false,
          sameSite: 'None',
        },
      ],
    })

    const result = runAuPocAudit({
      evidence,
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
      rules: [storageCookieRule],
    })

    assert.equal(result.findings.length, 1)
    const finding = result.findings[0]
    assert.ok(finding)
    assert.equal(finding.evidenceSnippet.includes('cookie:'), false)
    assert.ok(
      finding.evidenceSnippet.includes(
        'Set-Cookie attribute hygiene (lang=***[REDACTED]) missing [HttpOnly, Secure, SameSite]'
      )
    )
    assert.ok(
      finding.evidenceSnippet.includes(
        'Set-Cookie attribute hygiene (v=***[REDACTED]) missing [HttpOnly, Secure, SameSite]'
      )
    )
    assert.match(finding.summary, /client-side/)
    assert.deepEqual(finding.redactedEvidence.insecureCookies, [
      {
        name: 'lang',
        domain: 'client.session.example',
        path: '/v1',
        missingFlags: ['HttpOnly', 'Secure', 'SameSite'],
        maskedValue: '***[REDACTED]',
        fingerprintHmac: computeSecretFingerprint('en', TARGET_ID, REDACTION_SERVER_KEY),
      },
      {
        name: 'v',
        domain: 'client.session.example',
        path: '/1',
        missingFlags: ['HttpOnly', 'Secure', 'SameSite'],
        maskedValue: '***[REDACTED]',
        fingerprintHmac: computeSecretFingerprint('1', TARGET_ID, REDACTION_SERVER_KEY),
      },
    ])
    assert.ok(
      finding.secretFingerprints?.includes(
        computeSecretFingerprint('en', TARGET_ID, REDACTION_SERVER_KEY)
      )
    )
    assert.ok(
      finding.secretFingerprints?.includes(
        computeSecretFingerprint('1', TARGET_ID, REDACTION_SERVER_KEY)
      )
    )
  })

  it('spamActRule evaluates each <form> element independently without cross-</form> regex bleeding', () => {
    const twoFormsEvidence = emptyEvidence('https://example.com/', 'ok', {
      finalUrl: 'https://example.com/',
      renderedHtml: [
        '<html><body>',
        '<form action="/search"><input type="text" name="q" /></form>',
        '<form action="/newsletter"><input type="email" name="contact" /></form>',
        '</body></html>',
      ].join(''),
    })

    const twoFormsResult = runAuPocAudit({
      evidence: twoFormsEvidence,
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
      rules: [spamActRule],
    })
    assert.equal(twoFormsResult.findings.length, 1)
    assert.equal(twoFormsResult.findings[0]?.redactedEvidence.signupEmailFormObserved, true)
    assert.equal(twoFormsResult.findings[0]?.redactedEvidence.observedFormCount, 1)

    const outsideEmailEvidence = emptyEvidence('https://example.com/', 'ok', {
      finalUrl: 'https://example.com/',
      renderedHtml: [
        '<html><body>',
        '<form action="/a"><input type="text" /></form>',
        '<input type="email" />',
        '<form action="/b"><input type="submit" /></form>',
        '</body></html>',
      ].join(''),
    })

    const outsideEmailResult = runAuPocAudit({
      evidence: outsideEmailEvidence,
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
      rules: [spamActRule],
    })
    assert.equal(outsideEmailResult.findings.length, 1)
    assert.equal(outsideEmailResult.findings[0]?.redactedEvidence.signupEmailFormObserved, false)
    assert.equal(outsideEmailResult.findings[0]?.redactedEvidence.observedFormCount, 0)
  })
})
