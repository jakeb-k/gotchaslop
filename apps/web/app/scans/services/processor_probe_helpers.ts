import { randomBytes } from 'node:crypto'
import type {
  HarnessAllowlistEntry,
  SafeFetchOptions,
  SafeFetchResponse,
} from '@gotchaslop/audit-engine/network-guard'

export type DnsLookupFn = (hostname: string) => Promise<Array<{ address: string; family: number }>>

const DEV_SHOWCASE_HARNESS_ORIGINS = new Set([
  'http://demo-vibe-saas:4173',
  'http://localhost:4173',
  'http://127.0.0.1:4173',
])

const HARNESS_TOKEN_TTL_MS = 5 * 60 * 1000
const PRIVACY_PROBE_TIMEOUT_MS = 5000

export async function mintDevShowcaseHarness(
  targetUrl: string,
  nodeEnv: string | undefined,
  dnsLookupFn: DnsLookupFn
): Promise<{ harnessToken: string; harnessSecret: string } | null> {
  if (nodeEnv === 'production') return null
  let parsed: URL
  try {
    parsed = new URL(targetUrl)
  } catch {
    return null
  }
  if (!DEV_SHOWCASE_HARNESS_ORIGINS.has(parsed.origin)) return null
  const port = parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80
  const resolved = await dnsLookupFn(parsed.hostname).catch(() => [])
  if (resolved.length === 0) return null
  const expiresAt = Date.now() + HARNESS_TOKEN_TTL_MS
  const entries: HarnessAllowlistEntry[] = resolved.map((record) => ({
    host: parsed.hostname.toLowerCase(),
    ip: record.address,
    port,
    expiresAt,
  }))
  const { signHarnessAllowlistToken } = await import('@gotchaslop/audit-engine/network-guard')
  const harnessSecret = randomBytes(32).toString('hex')
  const harnessToken = signHarnessAllowlistToken(entries, harnessSecret)
  return { harnessToken, harnessSecret }
}

export async function probePrivacyPageStatus(
  targetUrl: string,
  harness: { harnessToken: string; harnessSecret: string } | null,
  safeFetchFn: (url: string, options?: SafeFetchOptions) => Promise<SafeFetchResponse>
): Promise<number | null> {
  let privacyUrl: string
  try {
    privacyUrl = new URL('/privacy', targetUrl).toString()
  } catch {
    return null
  }
  try {
    const res = await safeFetchFn(privacyUrl, {
      method: 'GET',
      timeoutMs: PRIVACY_PROBE_TIMEOUT_MS,
      ...(harness ?? {}),
    })
    return res.status
  } catch {
    return null
  }
}
