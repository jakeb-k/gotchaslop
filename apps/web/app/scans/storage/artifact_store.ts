import { createHash } from 'node:crypto'
import { Redactor } from '@gotchaslop/audit-engine/redactor'
import { signS3Request } from './s3_sigv4.js'

export interface PutArtifactInput {
  workspaceId: string
  scanExecutionId: string
  targetId: string
  kind: string
  storageKey: string
  contentType: string
  payload: string | Record<string, unknown> | unknown[]
  redactionServerKey?: string
}

export interface StoredArtifactResult {
  storageKey: string
  contentType: string
  byteSize: number
  sha256: string
  redactedCount: number
}

export interface DeleteObjectsFailure {
  key: string
  reason: string
}

export interface DeleteObjectsResult {
  deletedKeys: string[]
  failedKeys: DeleteObjectsFailure[]
}

export interface ArtifactStore {
  putRedactedArtifact(input: PutArtifactInput): Promise<StoredArtifactResult>
  getObject(storageKey: string): Promise<{ body: string; contentType: string } | null>
  deleteObjects(storageKeys: readonly string[]): Promise<DeleteObjectsResult>
}

export interface S3ArtifactStoreConfig {
  endpoint: string
  bucket: string
  region: string
  accessKeyId: string
  secretAccessKey: string
  timeoutMs?: number
  fetchFn?: typeof fetch
  redactor?: Redactor
}

const DEFAULT_S3_TIMEOUT_MS = 15_000

function resolveServerKey(explicitKey?: string): string {
  const key = explicitKey ?? process.env.REDACTION_HMAC_KEY ?? process.env.APP_KEY
  if (!key) {
    throw new Error('Missing redaction HMAC key: provide redactionServerKey or APP_KEY.')
  }
  return key
}

function serializeRedactedPayload(
  input: PutArtifactInput,
  redactor: Redactor
): { body: string; byteSize: number; sha256: string; redactedCount: number } {
  const context = {
    targetId: input.targetId,
    serverKey: resolveServerKey(input.redactionServerKey),
  }

  let body: string
  let redactedCount: number
  if (typeof input.payload === 'string') {
    const result = redactor.redactString(input.payload, context)
    body = result.text
    redactedCount = result.matches.length
  } else {
    const result = redactor.redactPayload(input.payload, context)
    body = JSON.stringify(result.data)
    redactedCount = result.redactedCount
  }

  const byteSize = Buffer.byteLength(body, 'utf8')
  const sha256 = createHash('sha256').update(body, 'utf8').digest('hex')
  return { body, byteSize, sha256, redactedCount }
}

function buildObjectUrl(endpoint: string, bucket: string, storageKey: string): URL {
  const cleanEndpoint = endpoint.replace(/\/+$/, '')
  const cleanKey = storageKey.replace(/^\/+/, '')
  return new URL(`${cleanEndpoint}/${encodeURIComponent(bucket)}/${cleanKey}`)
}

/**
 * S3/MinIO HTTP artifact store that unconditionally redacts payloads via Redactor
 * prior to SigV4-signed network transmission.
 */
export class S3CompatibleArtifactStore implements ArtifactStore {
  private readonly fetchFn: typeof fetch
  private readonly redactor: Redactor
  private readonly timeoutMs: number

  constructor(private readonly config: S3ArtifactStoreConfig) {
    this.fetchFn = config.fetchFn ?? fetch
    this.redactor = config.redactor ?? new Redactor()
    this.timeoutMs = config.timeoutMs ?? DEFAULT_S3_TIMEOUT_MS
  }

  async putRedactedArtifact(input: PutArtifactInput): Promise<StoredArtifactResult> {
    const prepared = serializeRedactedPayload(input, this.redactor)
    const url = buildObjectUrl(this.config.endpoint, this.config.bucket, input.storageKey)
    const headers = signS3Request({
      method: 'PUT',
      url,
      region: this.config.region,
      accessKeyId: this.config.accessKeyId,
      secretAccessKey: this.config.secretAccessKey,
      body: prepared.body,
      contentType: input.contentType,
    })

    const response = await this.fetchFn(url, {
      method: 'PUT',
      headers,
      body: prepared.body,
      signal: AbortSignal.timeout(this.timeoutMs),
    })
    await response.body?.cancel()
    if (!response.ok) {
      throw new Error(`S3 PUT failed for ${input.storageKey} with HTTP ${response.status}`)
    }

    return {
      storageKey: input.storageKey,
      contentType: input.contentType,
      byteSize: prepared.byteSize,
      sha256: prepared.sha256,
      redactedCount: prepared.redactedCount,
    }
  }

  async getObject(storageKey: string): Promise<{ body: string; contentType: string } | null> {
    const url = buildObjectUrl(this.config.endpoint, this.config.bucket, storageKey)
    const headers = signS3Request({
      method: 'GET',
      url,
      region: this.config.region,
      accessKeyId: this.config.accessKeyId,
      secretAccessKey: this.config.secretAccessKey,
    })

    const response = await this.fetchFn(url, {
      method: 'GET',
      headers,
      signal: AbortSignal.timeout(this.timeoutMs),
    })
    if (response.status === 404) {
      await response.body?.cancel()
      return null
    }
    if (!response.ok) {
      await response.body?.cancel()
      throw new Error(`S3 GET failed for ${storageKey} with HTTP ${response.status}`)
    }

    return {
      body: await response.text(),
      contentType: response.headers.get('content-type') ?? 'application/octet-stream',
    }
  }

  async deleteObjects(storageKeys: readonly string[]): Promise<DeleteObjectsResult> {
    const deletedKeys: string[] = []
    const failedKeys: DeleteObjectsFailure[] = []

    for (const key of storageKeys) {
      try {
        await this.deleteSingleObject(key)
        deletedKeys.push(key)
      } catch (error) {
        failedKeys.push({
          key,
          reason: error instanceof Error ? error.message : 'unknown_delete_error',
        })
      }
    }

    return { deletedKeys, failedKeys }
  }

  private async deleteSingleObject(storageKey: string): Promise<void> {
    const url = buildObjectUrl(this.config.endpoint, this.config.bucket, storageKey)
    const headers = signS3Request({
      method: 'DELETE',
      url,
      region: this.config.region,
      accessKeyId: this.config.accessKeyId,
      secretAccessKey: this.config.secretAccessKey,
    })

    const response = await this.fetchFn(url, {
      method: 'DELETE',
      headers,
      signal: AbortSignal.timeout(this.timeoutMs),
    })
    await response.body?.cancel()
    if (response.status === 404 || response.ok) {
      return
    }
    throw new Error(`S3 DELETE failed for ${storageKey} with HTTP ${response.status}`)
  }
}

export interface InMemoryArtifactEntry {
  body: string
  contentType: string
  byteSize: number
  sha256: string
  workspaceId: string
  scanExecutionId: string
  kind: string
}

/**
 * In-memory ArtifactStore fake for unit/integration tests that still enforces
 * mandatory Redactor scrubbing before storage.
 */
export class InMemoryArtifactStore implements ArtifactStore {
  readonly objects = new Map<string, InMemoryArtifactEntry>()
  private readonly redactor: Redactor
  private deleteFailureKeys = new Set<string>()

  constructor(redactor: Redactor = new Redactor()) {
    this.redactor = redactor
  }

  failDeleteForKeys(keys: readonly string[]): void {
    this.deleteFailureKeys = new Set(keys)
  }

  async putRedactedArtifact(input: PutArtifactInput): Promise<StoredArtifactResult> {
    const prepared = serializeRedactedPayload(input, this.redactor)
    this.objects.set(input.storageKey, {
      body: prepared.body,
      contentType: input.contentType,
      byteSize: prepared.byteSize,
      sha256: prepared.sha256,
      workspaceId: input.workspaceId,
      scanExecutionId: input.scanExecutionId,
      kind: input.kind,
    })
    return {
      storageKey: input.storageKey,
      contentType: input.contentType,
      byteSize: prepared.byteSize,
      sha256: prepared.sha256,
      redactedCount: prepared.redactedCount,
    }
  }

  async getObject(storageKey: string): Promise<{ body: string; contentType: string } | null> {
    const entry = this.objects.get(storageKey)
    if (!entry) {
      return null
    }
    return { body: entry.body, contentType: entry.contentType }
  }

  async deleteObjects(storageKeys: readonly string[]): Promise<DeleteObjectsResult> {
    const deletedKeys: string[] = []
    const failedKeys: DeleteObjectsFailure[] = []

    for (const key of storageKeys) {
      if (this.deleteFailureKeys.has(key)) {
        failedKeys.push({ key, reason: 'simulated_s3_transient_error' })
        continue
      }
      this.objects.delete(key)
      deletedKeys.push(key)
    }

    return { deletedKeys, failedKeys }
  }
}

function readS3EnvConfig() {
  const values = {
    S3_ENDPOINT: (process.env.S3_ENDPOINT ?? '').trim(),
    S3_BUCKET: (process.env.S3_BUCKET ?? '').trim(),
    S3_ACCESS_KEY_ID: (process.env.S3_ACCESS_KEY_ID ?? '').trim(),
    S3_SECRET_ACCESS_KEY: (process.env.S3_SECRET_ACCESS_KEY ?? '').trim(),
  }
  const missingKeys = Object.entries(values)
    .filter(([, value]) => value.length === 0)
    .map(([key]) => key)
  return { values, missingKeys }
}

export function createArtifactStoreFromEnv(fetchFn?: typeof fetch): ArtifactStore {
  const { values, missingKeys } = readS3EnvConfig()

  if (missingKeys.length === 0) {
    return new S3CompatibleArtifactStore({
      endpoint: values.S3_ENDPOINT,
      bucket: values.S3_BUCKET,
      region: (process.env.S3_REGION ?? '').trim() || 'us-east-1',
      accessKeyId: values.S3_ACCESS_KEY_ID,
      secretAccessKey: values.S3_SECRET_ACCESS_KEY,
      fetchFn,
    })
  }

  if (missingKeys.length < Object.keys(values).length) {
    throw new Error(
      `Incomplete S3 artifact store configuration; missing environment variable(s): ${missingKeys.join(', ')}.`
    )
  }

  if (process.env.NODE_ENV === 'production') {
    throw new Error(
      `Missing S3 artifact store configuration in production; required environment variables: ${missingKeys.join(', ')}.`
    )
  }

  return new InMemoryArtifactStore()
}
