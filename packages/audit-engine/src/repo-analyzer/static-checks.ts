import type { JurisdictionProfile } from '../contracts.js'
import {
  checkFontsAndSecurityHeaders,
  checkStripeConstructEventRawBody,
  checkTrackedEnvAndGitignore,
} from './checks-env-headers-stripe.js'
import {
  checkFirebaseFirestoreRules,
  checkSupabaseRlsMigrations,
} from './checks-supabase-firebase.js'
import type { PlatformDetectionResult, RawRepoFinding, RepoFileEntry } from './types.js'

export {
  checkFirebaseFirestoreRules,
  checkFontsAndSecurityHeaders,
  checkStripeConstructEventRawBody,
  checkSupabaseRlsMigrations,
  checkTrackedEnvAndGitignore,
}

/**
 * Executes all 5 static repository security/configuration checks over an
 * in-memory normalized repository tree.
 */
export function runStaticRepoChecks(
  files: readonly RepoFileEntry[],
  platform: PlatformDetectionResult,
  jurisdiction: JurisdictionProfile = 'AU'
): RawRepoFinding[] {
  return [
    ...checkSupabaseRlsMigrations(files, jurisdiction),
    ...checkFirebaseFirestoreRules(files, jurisdiction),
    ...checkTrackedEnvAndGitignore(files, jurisdiction),
    ...checkFontsAndSecurityHeaders(files, platform, jurisdiction),
    ...checkStripeConstructEventRawBody(files, jurisdiction),
  ]
}
