import type { NormalizedCookie } from '../../collector/types.js'
import type { RuleMetadata } from '../../contracts.js'
import { computeSecretFingerprint, maskSecret } from '../../redactor/index.js'
import { getAuthoritativeRuleScoring } from '../../rule-scoring-defaults.js'
import { buildRedactedFinding } from './helpers.js'
import type { AuPocFinding, AuPocRule, AuPocRuleContext } from './types.js'

const RULE_METADATA: RuleMetadata = {
  id: 'au-sec-storage-cookie-hygiene',
  version: '1.0.0',
  sourceCitation:
    'OWASP HTML5 Security Cheat Sheet; Privacy and Other Legislation Amendment Act 2024 (Cth) (statutory privacy tort)',
  sourceEffectiveDate: '2024-12-10',
  jurisdiction: 'AU',
  exclusions: [
    'Benign non-sensitive UI preference entries in Web Storage are excluded.',
    'Does not establish whether a serious invasion of privacy occurred or whether statutory defences apply.',
  ],
  evidenceBoundary:
    'Inspects client-accessible localStorage, sessionStorage, and browser cookies captured after page load; cannot inspect server-side session stores.',
}

const JWT_PATTERN = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/
const EMAIL_PATTERN = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i

interface StorageHit {
  storageType: 'localStorage' | 'sessionStorage'
  key: string
  reason: 'jwt_in_storage' | 'email_in_storage' | 'secret_in_storage'
  value: string
}

interface CookieHit {
  cookie: NormalizedCookie
  missingFlags: string[]
}

function scanStorage(
  storage: Record<string, string>,
  storageType: 'localStorage' | 'sessionStorage',
  context: AuPocRuleContext
): StorageHit[] {
  const hits: StorageHit[] = []
  const keys = Object.keys(storage).sort((a, b) => a.localeCompare(b))
  for (const key of keys) {
    const value = storage[key] ?? ''
    if (JWT_PATTERN.test(value)) {
      hits.push({ storageType, key, reason: 'jwt_in_storage', value })
    } else if (EMAIL_PATTERN.test(value)) {
      hits.push({ storageType, key, reason: 'email_in_storage', value })
    } else if (context.redactor.redactString(value, context.redactionContext).matches.length > 0) {
      hits.push({ storageType, key, reason: 'secret_in_storage', value })
    }
  }
  return hits
}

function findInsecureCookies(
  cookies: readonly NormalizedCookie[],
  setCookieHeader: string | undefined
): CookieHit[] {
  const headerOmitsSameSite =
    typeof setCookieHeader === 'string' && !/;\s*samesite=/i.test(setCookieHeader)
  const hits: CookieHit[] = []

  for (const cookie of cookies) {
    const missingFlags: string[] = []
    if (!cookie.httpOnly) missingFlags.push('HttpOnly')
    if (!cookie.secure) missingFlags.push('Secure')
    if (!cookie.sameSite || cookie.sameSite.toLowerCase() === 'none' || headerOmitsSameSite) {
      missingFlags.push('SameSite')
    }
    if (missingFlags.length > 0) {
      hits.push({ cookie, missingFlags })
    }
  }
  return hits
}

export const storageCookieRule: AuPocRule = {
  metadata: RULE_METADATA,
  evaluate(context: AuPocRuleContext): AuPocFinding[] {
    const { evidence } = context
    const storageHits = [
      ...scanStorage(evidence.localStorage, 'localStorage', context),
      ...scanStorage(evidence.sessionStorage, 'sessionStorage', context),
    ]
    const cookieHits = findInsecureCookies(evidence.cookies, evidence.responseHeaders['set-cookie'])

    if (storageHits.length === 0 && cookieHits.length === 0) {
      return []
    }

    const { targetId, serverKey } = context.redactionContext
    const redactedCookies = cookieHits.map((c) => {
      const maskedValue = maskSecret(c.cookie.value)
      const fingerprintHmac = c.cookie.value
        ? computeSecretFingerprint(c.cookie.value, targetId, serverKey)
        : null
      return {
        name: c.cookie.name,
        domain: c.cookie.domain,
        path: c.cookie.path,
        missingFlags: c.missingFlags,
        maskedValue,
        fingerprintHmac,
      }
    })

    const rawSnippetParts = [
      ...storageHits.map((h) => `${h.storageType}.${h.key}=${h.value} (${h.reason})`),
      ...redactedCookies.map(
        (c) =>
          `Set-Cookie attribute hygiene (${c.name}=${c.maskedValue}) missing [${c.missingFlags.join(', ')}]`
      ),
    ]

    const extraLiterals = storageHits.map((h) => h.value)
    const extraFingerprints = redactedCookies
      .map((c) => c.fingerprintHmac)
      .filter((fp): fp is string => fp !== null)

    return [
      buildRedactedFinding({
        rule: RULE_METADATA,
        classification: 'observed_fact',
        severity: 'high',
        title: 'Sensitive Web Storage entries or insecure cookie flags observed',
        summary:
          `Observed ${storageHits.length} sensitive Web Storage item(s) (JWT/email/secret) and ` +
          `${cookieHits.length} cookie(s) missing HttpOnly, Secure, or SameSite attributes. ` +
          'This raises client-side security-hygiene exposure and AU statutory privacy-tort risk signals (zero turnover threshold).',
        rawSnippet: rawSnippetParts.join(' | '),
        rawEvidence: {
          storageHits: storageHits.map((h) => ({
            storageType: h.storageType,
            key: h.key,
            reason: h.reason,
            value: h.value,
          })),
          insecureCookies: redactedCookies,
        },
        location: evidence.finalUrl ?? evidence.targetUrl,
        ...getAuthoritativeRuleScoring(RULE_METADATA.id),
        redactor: context.redactor,
        redactionContext: context.redactionContext,
        redactEmails: true,
        extraSecretLiterals: extraLiterals,
        extraFingerprints,
      }),
    ]
  },
}
