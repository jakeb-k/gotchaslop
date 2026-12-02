import { createHash, createHmac } from 'node:crypto'

export interface S3SigV4Input {
  method: 'GET' | 'PUT' | 'DELETE'
  url: URL
  region: string
  accessKeyId: string
  secretAccessKey: string
  body?: string
  contentType?: string
  now?: Date
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

function hmacSha256(key: string | Buffer, value: string): Buffer {
  return createHmac('sha256', key).update(value, 'utf8').digest()
}

function formatAmzDate(now: Date): { amzDate: string; dateStamp: string } {
  const iso = now.toISOString().replace(/[:-]|\.\d{3}/g, '')
  return { amzDate: iso, dateStamp: iso.slice(0, 8) }
}

function encodeCanonicalUri(pathname: string): string {
  return pathname
    .split('/')
    .map((segment) => encodeURIComponent(decodeURIComponent(segment)))
    .join('/')
}

function buildCanonicalQuery(searchParams: URLSearchParams): string {
  const entries = [...searchParams.entries()].sort(([a], [b]) => a.localeCompare(b))
  return entries
    .map(([key, value]) => `${encodeURIComponent(key)}=${encodeURIComponent(value)}`)
    .join('&')
}

function deriveSigningKey(secretAccessKey: string, dateStamp: string, region: string): Buffer {
  const kDate = hmacSha256(`AWS4${secretAccessKey}`, dateStamp)
  const kRegion = hmacSha256(kDate, region)
  const kService = hmacSha256(kRegion, 's3')
  return hmacSha256(kService, 'aws4_request')
}

/**
 * Produce AWS SigV4 signed request headers for path-style S3 / MinIO HTTP requests.
 */
export function signS3Request(input: S3SigV4Input): Record<string, string> {
  const now = input.now ?? new Date()
  const { amzDate, dateStamp } = formatAmzDate(now)
  const payloadHash = sha256Hex(input.body ?? '')

  const headersToSign: Array<[string, string]> = [
    ['host', input.url.host],
    ['x-amz-content-sha256', payloadHash],
    ['x-amz-date', amzDate],
  ]
  if (input.contentType) {
    headersToSign.push(['content-type', input.contentType])
  }
  headersToSign.sort(([a], [b]) => a.localeCompare(b))

  const canonicalHeaders = headersToSign.map(([k, v]) => `${k}:${v.trim()}\n`).join('')
  const signedHeaders = headersToSign.map(([k]) => k).join(';')
  const canonicalRequest = [
    input.method,
    encodeCanonicalUri(input.url.pathname),
    buildCanonicalQuery(input.url.searchParams),
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n')

  const scope = `${dateStamp}/${input.region}/s3/aws4_request`
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256Hex(canonicalRequest)].join('\n')
  const signingKey = deriveSigningKey(input.secretAccessKey, dateStamp, input.region)
  const signature = createHmac('sha256', signingKey).update(stringToSign, 'utf8').digest('hex')

  const headers: Record<string, string> = {
    'x-amz-content-sha256': payloadHash,
    'x-amz-date': amzDate,
    authorization: `AWS4-HMAC-SHA256 Credential=${input.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  }
  if (input.contentType) {
    headers['content-type'] = input.contentType
  }
  return headers
}
