import crypto from 'node:crypto'
import net from 'node:net'
import { stripIpBracketsAndZone } from './ip-policy.js'

export const MIN_HARNESS_SECRET_LENGTH = 32

export interface HarnessAllowlistEntry {
  host: string
  ip: string
  port: number
  expiresAt: number
}

export interface HarnessVerificationResult {
  valid: boolean
  entries: HarnessAllowlistEntry[]
  reason?: string
}

function isValidPort(port: unknown): port is number {
  return typeof port === 'number' && Number.isInteger(port) && port >= 1 && port <= 65535
}

function normalizeAndValidateEntry(raw: unknown): {
  entry?: HarnessAllowlistEntry
  reason?: string
} {
  if (typeof raw !== 'object' || raw === null) {
    return { reason: 'invalid_entry_schema' }
  }
  const c = raw as Record<string, unknown>
  if (typeof c.host !== 'string' || typeof c.ip !== 'string') {
    return { reason: 'invalid_entry_schema' }
  }
  if (typeof c.expiresAt !== 'number' || !Number.isFinite(c.expiresAt)) {
    return { reason: 'missing_expires_at' }
  }
  const host = c.host.toLowerCase().trim()
  if (!host || !isValidPort(c.port)) {
    return { reason: 'invalid_entry_port' }
  }
  const ip = stripIpBracketsAndZone(c.ip)
  if (net.isIP(ip) === 0) {
    return { reason: 'invalid_entry_ip' }
  }
  return { entry: { host, ip, port: c.port, expiresAt: c.expiresAt } }
}

function verifySignature(
  token: string,
  secret: string
): { payloadB64?: string; reason?: string } {
  const parts = token.split('.')
  const payloadB64 = parts[0]
  const providedSigB64 = parts[1]
  if (parts.length !== 2 || !payloadB64 || !providedSigB64) {
    return { reason: 'malformed_token' }
  }
  const expectedSig = crypto.createHmac('sha256', secret).update(payloadB64).digest()
  const providedSig = Buffer.from(providedSigB64, 'base64url')
  if (providedSig.length !== expectedSig.length || !crypto.timingSafeEqual(providedSig, expectedSig)) {
    return { reason: 'invalid_signature' }
  }
  return { payloadB64 }
}

function parseVerifiedEntries(
  payloadB64: string,
  nowMs: number
): HarnessVerificationResult {
  let parsed: unknown
  try {
    parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'))
  } catch {
    return { valid: false, entries: [], reason: 'invalid_payload_json' }
  }
  if (!Array.isArray(parsed)) {
    return { valid: false, entries: [], reason: 'invalid_payload_shape' }
  }
  const validEntries: HarnessAllowlistEntry[] = []
  for (const item of parsed) {
    const checked = normalizeAndValidateEntry(item)
    if (!checked.entry) {
      return { valid: false, entries: [], reason: checked.reason ?? 'invalid_entry_schema' }
    }
    if (checked.entry.expiresAt <= nowMs) {
      return { valid: false, entries: [], reason: 'token_expired' }
    }
    validEntries.push(checked.entry)
  }
  return { valid: true, entries: validEntries }
}

export function signHarnessAllowlistToken(
  entries: readonly HarnessAllowlistEntry[],
  secret: string
): string {
  if (!secret || secret.length < MIN_HARNESS_SECRET_LENGTH) {
    throw new Error(`Harness HMAC secret must be at least ${MIN_HARNESS_SECRET_LENGTH} characters`)
  }
  const normalized = entries.map((entry) => {
    const checked = normalizeAndValidateEntry(entry)
    if (!checked.entry) {
      throw new Error(`Invalid harness allowlist entry: ${checked.reason ?? 'invalid_entry'}`)
    }
    return checked.entry
  })
  const payloadB64 = Buffer.from(JSON.stringify(normalized), 'utf8').toString('base64url')
  const sigB64 = crypto.createHmac('sha256', secret).update(payloadB64).digest('base64url')
  return `${payloadB64}.${sigB64}`
}

export function verifyHarnessAllowlistToken(
  token: string | undefined,
  secret: string | undefined,
  nowMs: number = Date.now()
): HarnessVerificationResult {
  if (process.env.NODE_ENV === 'production') {
    return { valid: false, entries: [], reason: 'harness_disabled_in_production' }
  }
  if (!token) {
    return { valid: false, entries: [], reason: 'missing_token' }
  }
  if (!secret || secret.length < MIN_HARNESS_SECRET_LENGTH) {
    return { valid: false, entries: [], reason: 'missing_or_weak_secret' }
  }
  const sigCheck = verifySignature(token, secret)
  if (!sigCheck.payloadB64) {
    return { valid: false, entries: [], reason: sigCheck.reason ?? 'invalid_signature' }
  }
  return parseVerifiedEntries(sigCheck.payloadB64, nowMs)
}
