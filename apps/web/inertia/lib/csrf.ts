export interface ApiErrorPayload {
  error?: string
  message?: string
  errors?: Array<{ message?: string }>
}

export function readXsrfToken(): string | null {
  if (typeof document === 'undefined') {
    return null
  }
  const cookies = document.cookie.split(';')
  for (const part of cookies) {
    const trimmed = part.trim()
    if (trimmed.startsWith('XSRF-TOKEN=')) {
      const rawValue = trimmed.slice('XSRF-TOKEN='.length)
      try {
        return decodeURIComponent(rawValue)
      } catch {
        return rawValue
      }
    }
  }
  return null
}

function parseJsonObject(rawText: string): Record<string, unknown> | null {
  if (!rawText) {
    return {}
  }
  try {
    const parsed: unknown = JSON.parse(rawText)
    if (typeof parsed === 'object' && parsed !== null) {
      return parsed as Record<string, unknown>
    }
    return null
  } catch {
    return null
  }
}

function extractApiErrorMessage(parsed: Record<string, unknown> | null, status: number): string {
  if (parsed) {
    if (Array.isArray(parsed.errors) && parsed.errors.length > 0) {
      const first = parsed.errors[0] as { message?: unknown } | undefined
      if (typeof first?.message === 'string' && first.message.length > 0) {
        return first.message
      }
    }
    if (typeof parsed.message === 'string' && parsed.message.length > 0) {
      return parsed.message
    }
    if (typeof parsed.error === 'string' && parsed.error.length > 0) {
      return parsed.error
    }
  }
  return `Request failed with status ${status}`
}

export async function apiJsonRequest<T>(
  url: string,
  options: { method: 'GET' | 'POST' | 'DELETE'; body?: Record<string, unknown> }
): Promise<{ ok: true; status: number; data: T } | { ok: false; status: number; error: string }> {
  const xsrf = readXsrfToken()
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'Content-Type': 'application/json',
  }
  if (xsrf) {
    headers['X-XSRF-TOKEN'] = xsrf
  }

  try {
    const response = await fetch(url, {
      method: options.method,
      credentials: 'same-origin',
      headers,
      ...(options.body ? { body: JSON.stringify(options.body) } : {}),
    })

    const rawText = await response.text()
    const parsed = parseJsonObject(rawText)

    if (!response.ok) {
      return {
        ok: false,
        status: response.status,
        error: extractApiErrorMessage(parsed, response.status),
      }
    }

    if (parsed === null) {
      return {
        ok: false,
        status: response.status,
        error: 'Unexpected response format from the server. Please try again.',
      }
    }

    return { ok: true, status: response.status, data: parsed as T }
  } catch {
    return {
      ok: false,
      status: 0,
      error: 'Network error while talking to the server. Please try again.',
    }
  }
}
