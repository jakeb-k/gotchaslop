const CONFIDENCE_BADGES: Record<string, { symbol: string; label: string; classes: string }> = {
  high_deterministic_ast: {
    symbol: '[HIGH CONFIDENCE]',
    label: 'High (exact code match)',
    classes: 'border-emerald-400/50 bg-emerald-950/70 text-emerald-100',
  },
  medium_heuristic: {
    symbol: '[MED CONFIDENCE]',
    label: 'Medium (pattern match)',
    classes: 'border-amber-400/50 bg-amber-950/70 text-amber-100',
  },
  low_contextual: {
    symbol: '[LOW CONFIDENCE]',
    label: 'Low (needs review)',
    classes: 'border-sky-400/50 bg-sky-950/70 text-sky-100',
  },
}

const RISK_BADGES: Record<string, { symbol: string; label: string; classes: string }> = {
  low_deterministic: {
    symbol: '[LOW RISK]',
    label: 'Low risk (safe automated patch)',
    classes: 'border-emerald-400/50 bg-emerald-950/70 text-emerald-100',
  },
  medium_assisted: {
    symbol: '[MED RISK]',
    label: 'Medium risk (review before merge)',
    classes: 'border-amber-400/50 bg-amber-950/70 text-amber-100',
  },
  high_draft_manual: {
    symbol: '[HIGH RISK - DRAFT ONLY]',
    label: 'High risk (Draft PR for manual review)',
    classes: 'border-rose-400/60 bg-rose-950/80 text-rose-100',
  },
}

const GENERIC_REMEDIATION_ERROR =
  'Could not complete this fix request right now. Please refresh the page and try again.'

const REMEDIATION_ERROR_MESSAGES: Record<string, string> = {
  workspace_not_found: 'Your workspace could not be found. Refresh the page and try again.',
  invalid_finding_id: 'This issue reference is invalid. Refresh the page and try again.',
  finding_not_found: 'This issue could not be found anymore. Refresh the page and try again.',
  forbidden_workspace: 'You do not have permission to update fixes in this workspace.',
  forbidden_pr_write_permission:
    'The GitHub connection does not have permission to open pull requests in this repository.',
  rate_limited: 'Too many requests in a short time. Wait a moment and try again.',
  repository_not_linked:
    'No GitHub repository is linked to this app yet. Link a repo first before opening a Fix PR.',
  external_github_onboarding_disabled:
    'External GitHub Fix PRs are disabled in this workspace. Copy the AI builder prompt below instead.',
  no_automated_patches_available:
    'No safe automated patch is available for this item. Use the AI builder prompt and checklist below to fix it manually.',
  github_app_not_configured:
    'GitHub App credentials are not configured on this server. Copy the AI builder prompt to apply the fix locally.',
  github_pr_creation_failed:
    'GitHub rejected or timed out while creating the Fix PR. Wait a moment and try again.',
  forbidden_workflows_write_permission:
    'Fix PR creation blocked: workflow file edits are never permitted by policy.',
}

export function formatRemediationError(rawError: string): string {
  return REMEDIATION_ERROR_MESSAGES[rawError] ?? GENERIC_REMEDIATION_ERROR
}

export function ConfidenceBadge({ level }: { level: string }) {
  const meta = CONFIDENCE_BADGES[level] ?? {
    symbol: '[CONFIDENCE]',
    label: 'Needs review',
    classes: 'border-slate-500 bg-slate-800 text-slate-100',
  }
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-semibold ${meta.classes}`}
    >
      <span aria-hidden="true" className="font-mono">
        {meta.symbol}
      </span>
      <span>{meta.label}</span>
    </span>
  )
}

export function RegressionRiskBadge({ tier }: { tier: string }) {
  const meta = RISK_BADGES[tier] ?? {
    symbol: '[RISK]',
    label: 'Needs review',
    classes: 'border-slate-500 bg-slate-800 text-slate-100',
  }
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-semibold ${meta.classes}`}
    >
      <span aria-hidden="true" className="font-mono">
        {meta.symbol}
      </span>
      <span>{meta.label}</span>
    </span>
  )
}
