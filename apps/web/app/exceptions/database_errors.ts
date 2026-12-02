/**
 * Determine whether an unknown error represents a PostgreSQL unique-constraint violation (23505).
 */
export function isPgUniqueViolation(error: unknown): boolean {
  if (typeof error !== 'object' || error === null) {
    return false
  }

  const record = error as { code?: unknown; cause?: unknown }
  if (record.code === '23505') {
    return true
  }

  if (typeof record.cause === 'object' && record.cause !== null) {
    return (record.cause as { code?: unknown }).code === '23505'
  }

  return false
}
