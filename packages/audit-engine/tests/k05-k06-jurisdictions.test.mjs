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
import { assertNoBannedLegalFinalityWording } from '../dist/rules/au-poc/index.js'
import {
  GEO_PRELOAD_SCOPE_BOUNDARY_NOTE,
  preloadJurisdictionDetails,
  preloadJurisdictionFromCountry,
  runJurisdictionAudit,
  usCaCaloppaPrivacyPolicyRule,
  usCaCcpaCpraTrackersRule,
  usCoppaLeadRule,
  usFtcAiClaimsRule,
} from '../dist/rules/jurisdictions/index.js'
import { axeTriageRule, createHeadersCorsRule, headersCorsRule } from '../dist/rules/runtime/index.js'

const HARNESS_SECRET = 'gotchaslop-k05-k06-jurisdictions-secret-2026-32plus'
const DEMO_HOST = 'vibe-saas-broken.gotchaslop.test'
const TARGET_ID = 'target-vibe-saas-broken-jurisdictions'
const REDACTION_SERVER_KEY = 'gotchaslop-redaction-server-key-32bytes-min'

const FORBIDDEN_RAW_LITERALS = [
  SYNTHETIC_STRIPE_KEY,
  SYNTHETIC_NEXT_PUBLIC_SECRET,
  SYNTHETIC_SUPABASE_SERVICE_ROLE_JWT,
  'gotchaslop_synthetic_sig_not_a_real_key',
  'gotchaslop_synthetic_session_001',
  SYNTHETIC_USER_EMAIL,
]

function assertCommonFindingInvariants(result, allowedJurisdictions) {
  assertNoBannedLegalFinalityWording(result.findings)
  for (const finding of result.findings) {
    assert.ok(finding.rule.id)
    assert.ok(finding.rule.version)
    assert.ok(finding.rule.sourceCitation)
    assert.ok(finding.rule.sourceEffectiveDate)
    assert.ok(allowedJurisdictions.includes(finding.rule.jurisdiction))
    assert.ok(Array.isArray(finding.rule.exclusions) && finding.rule.exclusions.length > 0)
    assert.ok(finding.rule.evidenceBoundary)
  }
  const serialized = JSON.stringify(result)
  for (const raw of FORBIDDEN_RAW_LITERALS) {
    assert.equal(
      serialized.includes(raw),
      false,
      `Serialized audit result must never contain raw secret/PII "${raw}"`
    )
  }
}

describe('K05 & K06 — US-Federal, composed US-CA, AU runtime rules & geo-preload', () => {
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

  it('audits demos/vibe-saas-broken across US-Federal, composed US-CA, and AU with byte-identical determinism', async () => {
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

      // 1. US-Federal profile
      const usFed1 = runJurisdictionAudit({
        evidence: evidence1,
        jurisdiction: 'US-Federal',
        targetId: TARGET_ID,
        serverKey: REDACTION_SERVER_KEY,
        privacyPageStatus: privacyRes.status,
        repoConnected: false,
      })
      const usFed2 = runJurisdictionAudit({
        evidence: evidence2,
        jurisdiction: 'US-Federal',
        targetId: TARGET_ID,
        serverKey: REDACTION_SERVER_KEY,
        privacyPageStatus: privacyRes.status,
        repoConnected: false,
      })
      assert.equal(JSON.stringify(usFed1, null, 2), JSON.stringify(usFed2, null, 2))
      assert.equal(usFed1.status, 'completed')
      assert.equal(usFed1.jurisdiction, 'US-Federal')
      assert.deepEqual(usFed1.composedProfiles, ['US-Federal'])
      assertCommonFindingInvariants(usFed1, ['US-Federal'])

      const usFedRules = new Set(usFed1.findings.map((f) => f.rule.id))
      assert.ok(usFedRules.has('us-ftc-ai-claims'))
      assert.ok(usFedRules.has('us-coppa-lead'))
      assert.ok(usFedRules.has('runtime-sec-http-headers-cors'))
      assert.ok(usFedRules.has('runtime-a11y-axe-triage'))
      assert.ok(usFedRules.has('au-sec-client-secret-leak'))
      assert.ok(usFedRules.has('au-sec-storage-cookie-hygiene'))
      assert.ok(usFedRules.has('au-repo-checks-not-assessed'))
      assert.equal(usFedRules.has('us-ca-caloppa-privacy-policy'), false)
      assert.equal(usFedRules.has('au-spam-act-electronic-messaging'), false)

      const ftcFinding = usFed1.findings.find((f) => f.rule.id === 'us-ftc-ai-claims')
      assert.equal(ftcFinding?.classification, 'observed_fact')
      assert.equal(ftcFinding?.severity, 'high')
      assert.match(ftcFinding?.summary ?? '', /FTC Section 5/i)
      assert.match(ftcFinding?.summary ?? '', /\$0 revenue threshold/i)

      const coppaFinding = usFed1.findings.find((f) => f.rule.id === 'us-coppa-lead')
      assert.equal(coppaFinding?.classification, 'conditional_signal')
      assert.equal(coppaFinding?.severity, 'info')
      assert.match(coppaFinding?.summary ?? '', /under 13/i)
      assert.match(coppaFinding?.summary ?? '', /actual knowledge/i)

      const headersFinding = usFed1.findings.find((f) => f.rule.id === 'runtime-sec-http-headers-cors')
      assert.equal(headersFinding?.classification, 'observed_fact')
      assert.equal(headersFinding?.severity, 'medium')
      assert.equal(headersFinding?.redactedEvidence.builderPreviewDetected, true)
      assert.equal(
        /X-Frame-Options:\s*DENY/i.test(JSON.stringify(headersFinding)),
        false,
        'Headers rule must never recommend X-Frame-Options: DENY on Lovable/Bolt preview apps'
      )

      const axeFindings = usFed1.findings.filter((f) => f.rule.id === 'runtime-a11y-axe-triage')
      assert.ok(axeFindings.length >= 3)
      for (const axe of axeFindings) {
        assert.equal(axe.classification, 'observed_fact')
        assert.match(axe.summary, /axe-core technical triage/i)
        assert.match(axe.summary, /manual verification/i)
      }

      const notAssessed = usFed1.findings.find((f) => f.rule.id === 'au-repo-checks-not-assessed')
      assert.equal(notAssessed?.classification, 'not_assessed')

      // 2. US-CA profile explicitly composing US-Federal + California
      const usCa1 = runJurisdictionAudit({
        evidence: evidence1,
        jurisdiction: 'US-CA',
        targetId: TARGET_ID,
        serverKey: REDACTION_SERVER_KEY,
        privacyPageStatus: privacyRes.status,
        repoConnected: false,
      })
      const usCa2 = runJurisdictionAudit({
        evidence: evidence2,
        jurisdiction: 'US-CA',
        targetId: TARGET_ID,
        serverKey: REDACTION_SERVER_KEY,
        privacyPageStatus: privacyRes.status,
        repoConnected: false,
      })
      assert.equal(JSON.stringify(usCa1, null, 2), JSON.stringify(usCa2, null, 2))
      assert.equal(usCa1.status, 'completed')
      assert.equal(usCa1.jurisdiction, 'US-CA')
      assert.deepEqual(usCa1.composedProfiles, ['US-Federal', 'US-CA'])
      assertCommonFindingInvariants(usCa1, ['US-Federal', 'US-CA'])

      const usCaByRule = new Map(usCa1.findings.map((f) => [f.rule.id, f]))
      // Composed US-Federal findings retain US-Federal jurisdiction
      assert.equal(usCaByRule.get('us-ftc-ai-claims')?.rule.jurisdiction, 'US-Federal')
      assert.equal(usCaByRule.get('us-coppa-lead')?.rule.jurisdiction, 'US-Federal')

      // California CalOPPA ($0 threshold)
      const caloppa = usCaByRule.get('us-ca-caloppa-privacy-policy')
      assert.ok(caloppa)
      assert.equal(caloppa.classification, 'observed_fact')
      assert.equal(caloppa.severity, 'high')
      assert.equal(caloppa.rule.jurisdiction, 'US-CA')
      assert.match(caloppa.summary, /CalOPPA/)
      assert.match(caloppa.summary, /\$0 revenue threshold/)

      // California CCPA/CPRA (USD $26.625M / 100k-consumer / 50%-revenue)
      const ccpa = usCaByRule.get('us-ca-ccpa-cpra-trackers')
      assert.ok(ccpa)
      assert.equal(ccpa.classification, 'conditional_signal')
      assert.equal(ccpa.severity, 'medium')
      assert.equal(ccpa.rule.jurisdiction, 'US-CA')
      for (const fieldText of [ccpa.summary, ccpa.rule.evidenceBoundary, ccpa.rule.exclusions.join(' ')]) {
        assert.match(fieldText, /USD \$26\.625M/)
        assert.match(fieldText, /100k-consumer/)
        assert.match(fieldText, /50%-revenue/)
      }

      // 3. AU profile (AU POC + headers/CORS + axe-core triage)
      const au1 = runJurisdictionAudit({
        evidence: evidence1,
        jurisdiction: 'AU',
        targetId: TARGET_ID,
        serverKey: REDACTION_SERVER_KEY,
        privacyPageStatus: privacyRes.status,
        repoConnected: false,
      })
      const au2 = runJurisdictionAudit({
        evidence: evidence2,
        jurisdiction: 'AU',
        targetId: TARGET_ID,
        serverKey: REDACTION_SERVER_KEY,
        privacyPageStatus: privacyRes.status,
        repoConnected: false,
      })
      assert.equal(JSON.stringify(au1, null, 2), JSON.stringify(au2, null, 2))
      assert.equal(au1.status, 'completed')
      assert.equal(au1.jurisdiction, 'AU')
      assert.deepEqual(au1.composedProfiles, ['AU'])
      assertCommonFindingInvariants(au1, ['AU'])

      const auRules = new Set(au1.findings.map((f) => f.rule.id))
      assert.ok(auRules.has('au-sec-client-secret-leak'))
      assert.ok(auRules.has('au-sec-storage-cookie-hygiene'))
      assert.ok(auRules.has('au-priv-third-party-trackers-app1-app8'))
      assert.ok(auRules.has('au-acl-misleading-ai-refund-cues'))
      assert.ok(auRules.has('au-spam-act-electronic-messaging'))
      assert.ok(auRules.has('au-repo-checks-not-assessed'))
      assert.ok(auRules.has('runtime-sec-http-headers-cors'))
      assert.ok(auRules.has('runtime-a11y-axe-triage'))

      const auSpam = au1.findings.find((f) => f.rule.id === 'au-spam-act-electronic-messaging')
      assert.equal(auSpam?.classification, 'cannot_determine')
      const auApp = au1.findings.find((f) => f.rule.id === 'au-priv-third-party-trackers-app1-app8')
      assert.match(auApp?.summary ?? '', /AUD \$3M/)
    } finally {
      await proxy.stop()
    }
  })

  it('preloadJurisdictionFromCountry maps AU, US/CA, US/NY, and unknown headers with scope-boundary note', () => {
    assert.equal(preloadJurisdictionFromCountry('AU'), 'AU')
    assert.equal(preloadJurisdictionFromCountry('au', 'NSW'), 'AU')
    assert.equal(preloadJurisdictionFromCountry('US', 'CA'), 'US-CA')
    assert.equal(preloadJurisdictionFromCountry('us', 'ca'), 'US-CA')
    assert.equal(preloadJurisdictionFromCountry('US', 'US-CA'), 'US-CA')
    assert.equal(preloadJurisdictionFromCountry('US', 'California'), 'US-CA')
    assert.equal(preloadJurisdictionFromCountry('US', 'NY'), 'US-Federal')
    assert.equal(preloadJurisdictionFromCountry('US'), 'US-Federal')
    assert.equal(preloadJurisdictionFromCountry('GB', 'LND'), 'AU')
    assert.equal(preloadJurisdictionFromCountry(undefined, undefined), 'AU')

    const usCaDetails = preloadJurisdictionDetails('US', 'CA')
    assert.deepEqual(usCaDetails, {
      jurisdiction: 'US-CA',
      matchedCountry: 'US',
      matchedRegion: 'CA',
      defaultedToFallback: false,
      scopeBoundaryNote: GEO_PRELOAD_SCOPE_BOUNDARY_NOTE,
    })

    const fallbackDetails = preloadJurisdictionDetails('DE')
    assert.equal(fallbackDetails.jurisdiction, 'AU')
    assert.equal(fallbackDetails.defaultedToFallback, true)
    assert.ok(fallbackDetails.scopeBoundaryNote.includes('AU, US-Federal, or US-CA'))
  })

  it('headersCorsRule checks HSTS on HTTPS, wildcard+credentials CORS, and clean headers', () => {
    const insecureHttps = emptyEvidence('https://app.example.com/', 'ok', {
      finalUrl: 'https://app.example.com/',
      responseHeaders: {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Credentials': 'true',
      },
      renderedHtml: '<html><body><p>Plain app</p></body></html>',
    })

    const res = runJurisdictionAudit({
      evidence: insecureHttps,
      jurisdiction: 'US-Federal',
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
      rules: [createHeadersCorsRule('US-Federal')],
    })
    assert.equal(res.findings.length, 1)
    const finding = res.findings[0]
    assert.ok(finding)
    assert.equal(finding.rule.jurisdiction, 'US-Federal')
    assert.deepEqual(finding.redactedEvidence.missingHeaders, [
      'X-Content-Type-Options: nosniff',
      'Referrer-Policy',
      'Strict-Transport-Security',
    ])
    assert.equal(finding.redactedEvidence.permissiveCorsWildcardCredentials, true)
    assert.equal(finding.redactedEvidence.builderPreviewDetected, false)

    const cleanHttps = emptyEvidence('https://secure.example.com/', 'ok', {
      finalUrl: 'https://secure.example.com/',
      responseHeaders: {
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'strict-origin-when-cross-origin',
        'strict-transport-security': 'max-age=31536000; includeSubDomains',
      },
    })
    const cleanRes = runJurisdictionAudit({
      evidence: cleanHttps,
      jurisdiction: 'AU',
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
      rules: [headersCorsRule],
    })
    assert.equal(cleanRes.findings.length, 0)
  })

  it('axeTriageRule maps all impact levels deterministically and emits [] when clean', () => {
    const evidenceWithAxe = emptyEvidence('https://a11y.example.com/', 'ok', {
      finalUrl: 'https://a11y.example.com/',
      axeFindings: [
        {
          id: 'z-minor-rule',
          impact: 'minor',
          description: 'Minor issue',
          help: 'Minor help',
          helpUrl: 'https://dequeuniversity.com/rules/axe/4.10/minor',
          tags: ['wcag2a'],
          nodes: [{ target: ['#footer'], html: '<footer></footer>' }],
        },
        {
          id: 'a-critical-rule',
          impact: 'critical',
          description: 'Critical issue',
          help: 'Critical help',
          helpUrl: 'https://dequeuniversity.com/rules/axe/4.10/critical',
          tags: ['wcag2a'],
          nodes: [{ target: ['#img1'], html: '<img src="/a.png">', failureSummary: 'Fix alt' }],
        },
        {
          id: 'b-serious-rule',
          impact: 'serious',
          description: 'Serious issue',
          help: 'Serious help',
          helpUrl: 'https://dequeuniversity.com/rules/axe/4.10/serious',
          tags: ['wcag2aa'],
          nodes: [{ target: ['.contrast'], html: '<p>Low</p>' }],
        },
        {
          id: 'c-moderate-rule',
          impact: 'moderate',
          description: 'Moderate issue',
          help: 'Moderate help',
          helpUrl: 'https://dequeuniversity.com/rules/axe/4.10/moderate',
          tags: ['best-practice'],
          nodes: [{ target: ['main'], html: '<main></main>' }],
        },
        {
          id: 'd-null-impact-rule',
          impact: null,
          description: 'Unknown impact',
          help: 'Info help',
          helpUrl: 'https://dequeuniversity.com/rules/axe/4.10/info',
          tags: [],
          nodes: [],
        },
      ],
    })

    const res = runJurisdictionAudit({
      evidence: evidenceWithAxe,
      jurisdiction: 'AU',
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
      rules: [axeTriageRule],
    })

    assert.equal(res.findings.length, 5)
    assert.deepEqual(
      res.findings.map((f) => [f.redactedEvidence.axeRuleId, f.severity]),
      [
        ['a-critical-rule', 'critical'],
        ['b-serious-rule', 'high'],
        ['c-moderate-rule', 'medium'],
        ['z-minor-rule', 'low'],
        ['d-null-impact-rule', 'info'],
      ]
    )

    const cleanRes = runJurisdictionAudit({
      evidence: emptyEvidence('https://clean.example.com/', 'ok'),
      jurisdiction: 'AU',
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
      rules: [axeTriageRule],
    })
    assert.equal(cleanRes.findings.length, 0)
  })

  it('handles US rule edge cases, connected repos, control stops, and runner validation', () => {
    // Child-directed cues trigger COPPA lead; visible age-gate suppresses it
    const childCueEvidence = emptyEvidence('https://kids.example.com/', 'ok', {
      finalUrl: 'https://kids.example.com/',
      domText: 'Welcome to Kids Mode for children under 13!',
      renderedHtml: '<html><body><p>Welcome to Kids Mode for children under 13!</p></body></html>',
    })
    const coppaTriggered = runJurisdictionAudit({
      evidence: childCueEvidence,
      jurisdiction: 'US-Federal',
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
      rules: [usCoppaLeadRule, usFtcAiClaimsRule],
    })
    assert.equal(coppaTriggered.findings.length, 1)
    assert.equal(coppaTriggered.findings[0]?.rule.id, 'us-coppa-lead')

    const ageGatedEvidence = emptyEvidence('https://kids.example.com/', 'ok', {
      finalUrl: 'https://kids.example.com/',
      domText: 'For kids. Please enter your date of birth to verify your age.',
      renderedHtml:
        '<html><body><form><input type="email" /><input name="dob" placeholder="date of birth" /></form></body></html>',
    })
    const coppaSuppressed = runJurisdictionAudit({
      evidence: ageGatedEvidence,
      jurisdiction: 'US-Federal',
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
      rules: [usCoppaLeadRule],
    })
    assert.equal(coppaSuppressed.findings.length, 0)

    // Clean US-CA page with /privacy link, 200 status, opt-out link, and connected repo emits 0 findings
    const cleanCaEvidence = emptyEvidence('https://clean.ca.example.com/', 'ok', {
      finalUrl: 'https://clean.ca.example.com/',
      responseHeaders: {
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'strict-origin-when-cross-origin',
        'strict-transport-security': 'max-age=31536000',
      },
      renderedHtml:
        '<html><body><a href="/privacy">Privacy Policy</a><a href="/choices">Do Not Sell or Share My Personal Information</a></body></html>',
      domText: 'Privacy Policy Do Not Sell or Share My Personal Information',
      thirdPartyRequests: [
        {
          url: 'https://fonts.googleapis.com/css2?family=Inter',
          resourceType: 'stylesheet',
          method: 'GET',
          status: 200,
        },
      ],
    })
    const cleanCaResult = runJurisdictionAudit({
      evidence: cleanCaEvidence,
      jurisdiction: 'US-CA',
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
      privacyPageStatus: 200,
      repoConnected: true,
    })
    assert.equal(cleanCaResult.findings.length, 0)

    // No third-party requests -> CCPA rule does not fire
    const noTrackersCa = runJurisdictionAudit({
      evidence: emptyEvidence('https://notrackers.example.com/', 'ok', {
        renderedHtml: '<html><body><a href="/privacy">Privacy</a></body></html>',
      }),
      jurisdiction: 'US-CA',
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
      privacyPageStatus: 200,
      rules: [usCaCaloppaPrivacyPolicyRule, usCaCcpaCpraTrackersRule],
    })
    assert.equal(noTrackersCa.findings.length, 0)

    // Control stop & failed collector state
    const blocked = runJurisdictionAudit({
      evidence: emptyEvidence('https://blocked.example.com/', 'incomplete_blocked_by_control', {
        controlReason: 'http_429',
      }),
      jurisdiction: 'US-CA',
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
    })
    assert.deepEqual(blocked, {
      status: 'incomplete_blocked_by_control',
      jurisdiction: 'US-CA',
      composedProfiles: ['US-Federal', 'US-CA'],
      controlReason: 'http_429',
      findings: [],
    })

    const failed = runJurisdictionAudit({
      evidence: emptyEvidence('http://127.0.0.1/', 'blocked_by_ssrf', {
        errorMessage: 'Blocked private IP',
      }),
      jurisdiction: 'US-Federal',
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
    })
    assert.equal(failed.status, 'failed_recoverable')
    assert.match(failed.errorMessage ?? '', /Blocked private IP/)

    // Input validation
    assert.throws(
      () =>
        runJurisdictionAudit({
          evidence: cleanCaEvidence,
          jurisdiction: 'US-CA',
          targetId: '',
          serverKey: REDACTION_SERVER_KEY,
        }),
      /targetId/
    )
    assert.throws(
      () =>
        runJurisdictionAudit({
          evidence: cleanCaEvidence,
          jurisdiction: 'US-CA',
          targetId: TARGET_ID,
          serverKey: '',
        }),
      /serverKey/
    )
    assert.throws(
      () =>
        runJurisdictionAudit({
          evidence: cleanCaEvidence,
          jurisdiction: 'UK',
          targetId: TARGET_ID,
          serverKey: REDACTION_SERVER_KEY,
        }),
      /Unsupported jurisdiction/
    )

    // Secret scrubbing in runJurisdictionAudit
    const secret = 'sk_test_mock_jurisdiction_secret_987654'
    const secretRule = {
      metadata: {
        id: 'mock-us-secret',
        version: '1.0.0',
        sourceCitation: 'OWASP',
        sourceEffectiveDate: '2026-01-01',
        jurisdiction: 'US-Federal',
        exclusions: ['Mock'],
        evidenceBoundary: 'Mock',
      },
      evaluate() {
        return [
          {
            id: 'mock-us-secret:1',
            rule: this.metadata,
            classification: 'observed_fact',
            severity: 'critical',
            title: `Secret ${secret}`,
            summary: `Summary ${secret}`,
            evidenceSnippet: `Snippet ${secret}`,
            location: `https://user:${secret}@example.com/`,
            confidenceLevel: 'high_deterministic_ast',
            regressionRiskTier: 'high_draft_manual',
            redactedEvidence: { raw: secret },
            secretFingerprintHmac: null,
          },
        ]
      },
    }
    const scrubbed = runJurisdictionAudit({
      evidence: cleanCaEvidence,
      jurisdiction: 'US-Federal',
      targetId: TARGET_ID,
      serverKey: REDACTION_SERVER_KEY,
      rules: [secretRule],
    })
    assert.equal(JSON.stringify(scrubbed).includes(secret), false)
    assert.ok(
      scrubbed.findings[0]?.secretFingerprints?.includes(
        computeSecretFingerprint(secret, TARGET_ID, REDACTION_SERVER_KEY)
      )
    )
  })

  it('throws when a rule emits banned legal-finality wording ("Non-compliant" or "illegal")', () => {
    const baseEvidence = emptyEvidence('https://wording-guard.example.com/', 'ok', {
      finalUrl: 'https://wording-guard.example.com/',
    })

    const makeBannedRule = (id, title, summary) => ({
      metadata: {
        id,
        version: '1.0.0',
        sourceCitation: 'Test Fixture',
        sourceEffectiveDate: '2026-01-01',
        jurisdiction: 'US-Federal',
        exclusions: ['Test mock'],
        evidenceBoundary: 'Test mock',
      },
      evaluate() {
        return [
          {
            id: `${id}:1`,
            rule: this.metadata,
            classification: 'observed_fact',
            severity: 'high',
            title,
            summary,
            evidenceSnippet: 'mock',
            location: 'https://wording-guard.example.com/',
            confidenceLevel: 'high_deterministic_ast',
            regressionRiskTier: 'low_deterministic',
            redactedEvidence: {},
            secretFingerprintHmac: null,
          },
        ]
      },
    })

    assert.throws(
      () =>
        runJurisdictionAudit({
          evidence: baseEvidence,
          jurisdiction: 'US-Federal',
          targetId: TARGET_ID,
          serverKey: REDACTION_SERVER_KEY,
          rules: [
            makeBannedRule(
              'mock-banned-non-compliant',
              'Non-compliant privacy footer',
              'Observed missing footer link.'
            ),
          ],
        }),
      /Banned legal-finality wording/i
    )

    assert.throws(
      () =>
        runJurisdictionAudit({
          evidence: baseEvidence,
          jurisdiction: 'US-CA',
          targetId: TARGET_ID,
          serverKey: REDACTION_SERVER_KEY,
          rules: [
            makeBannedRule(
              'mock-banned-illegal',
              'Privacy notice check',
              'This configuration is illegal under California law.'
            ),
          ],
        }),
      /Banned legal-finality wording/i
    )
  })
})
