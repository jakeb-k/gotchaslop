import { GitHubRestFixPrWriter, type GitHubFixPrWriter } from '@gotchaslop/audit-engine/remediation'
import type { GitHubProviderAdapter } from '../../github/github_provider_types.js'
import { GitHubRestProviderAdapter } from '../../github/github_rest_provider_adapter.js'
import type { RemediationFindingContext } from '../types.js'

export type ProviderResolutionResult =
  | { ok: true; provider: GitHubProviderAdapter; writer: GitHubFixPrWriter }
  | { ok: false; status: 503; error: 'github_app_not_configured' }

function readGitHubAppCredentials(): { appId: string; privateKey: string } | null {
  const appId = process.env.GITHUB_APP_ID?.trim()
  const privateKey = process.env.GITHUB_APP_PRIVATE_KEY?.trim()
  return appId && privateKey ? { appId, privateKey } : null
}

export function resolveRemediationProviderAndWriter(params: {
  context: RemediationFindingContext
  externalEnabled: boolean
  injectedProvider?: GitHubProviderAdapter
  injectedWriter?: GitHubFixPrWriter
  defaultProvider: GitHubProviderAdapter
  defaultWriter: GitHubFixPrWriter
}): ProviderResolutionResult {
  if (params.context.linkedRepo?.isSandbox) {
    return {
      ok: true,
      provider: params.injectedProvider ?? params.defaultProvider,
      writer: params.injectedWriter ?? params.defaultWriter,
    }
  }
  if (params.injectedProvider && params.injectedWriter) {
    return { ok: true, provider: params.injectedProvider, writer: params.injectedWriter }
  }
  const creds = params.externalEnabled ? readGitHubAppCredentials() : null
  if (!creds) {
    return { ok: false, status: 503, error: 'github_app_not_configured' }
  }
  return {
    ok: true,
    provider:
      params.injectedProvider ??
      new GitHubRestProviderAdapter({ appId: creds.appId, appPrivateKeyPem: creds.privateKey }),
    writer: params.injectedWriter ?? new GitHubRestFixPrWriter(),
  }
}
