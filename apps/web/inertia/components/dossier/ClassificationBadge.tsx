import type { FindingClassification, FindingSeverity } from '@gotchaslop/audit-engine'
import type { DispositionStatus } from '../../../app/dispositions/types.js'

const CLASSIFICATION_STYLES: Record<
  FindingClassification | 'blocked_by_target_control',
  { symbol: string; label: string; classes: string }
> = {
  observed_fact: {
    symbol: '[!]',
    label: 'Observed Fact',
    classes: 'border-rose-400/50 bg-rose-950/70 text-rose-100',
  },
  conditional_signal: {
    symbol: '[?]',
    label: 'Conditional Signal',
    classes: 'border-amber-400/50 bg-amber-950/70 text-amber-100',
  },
  cannot_determine: {
    symbol: '[~]',
    label: 'Cannot Determine',
    classes: 'border-sky-400/50 bg-sky-950/70 text-sky-100',
  },
  not_assessed: {
    symbol: '[-]',
    label: 'Not Assessed',
    classes: 'border-slate-500 bg-slate-800 text-slate-100',
  },
  blocked_by_target_control: {
    symbol: '[X]',
    label: 'Blocked by Target Control',
    classes: 'border-orange-400/50 bg-orange-950/70 text-orange-100',
  },
}

const SEVERITY_STYLES: Record<FindingSeverity, { symbol: string; label: string; classes: string }> = {
  critical: {
    symbol: '[CRIT]',
    label: 'Critical',
    classes: 'border-rose-400/60 bg-rose-950/80 text-rose-100',
  },
  high: {
    symbol: '[HIGH]',
    label: 'High',
    classes: 'border-orange-400/60 bg-orange-950/80 text-orange-100',
  },
  medium: {
    symbol: '[MED]',
    label: 'Medium',
    classes: 'border-amber-400/60 bg-amber-950/80 text-amber-100',
  },
  low: {
    symbol: '[LOW]',
    label: 'Low',
    classes: 'border-sky-400/50 bg-sky-950/70 text-sky-100',
  },
  info: {
    symbol: '[INFO]',
    label: 'Note',
    classes: 'border-slate-500 bg-slate-800 text-slate-100',
  },
}

const DISPOSITION_STYLES: Record<
  DispositionStatus | 'open',
  { symbol: string; label: string; classes: string }
> = {
  open: {
    symbol: '[OPEN]',
    label: 'Needs Review',
    classes: 'border-sky-400/50 bg-sky-950/60 text-sky-100',
  },
  false_positive: {
    symbol: '[FP]',
    label: 'False Positive',
    classes: 'border-emerald-400/50 bg-emerald-950/70 text-emerald-100',
  },
  not_applicable: {
    symbol: '[N/A]',
    label: 'Not Applicable',
    classes: 'border-slate-500 bg-slate-800 text-slate-100',
  },
  needs_expert_review: {
    symbol: '[REV]',
    label: 'Needs Expert Review',
    classes: 'border-amber-400/50 bg-amber-950/70 text-amber-100',
  },
  withdrawn: {
    symbol: '[WD]',
    label: 'Withdrawn',
    classes: 'border-slate-500 bg-slate-800 text-slate-200',
  },
}

const REMEDIATION_STATUS_LABELS: Record<string, string> = {
  draft: 'Draft plan',
  planned: 'Plan ready',
  ready: 'Ready for PR',
  pr_opened: 'PR open',
  draft_pr_opened: 'Draft PR open',
  regression_detected: 'Regression detected',
  merged: 'PR merged',
  closed: 'PR closed',
  failed: 'PR failed',
}

export function formatDispositionLabel(status: DispositionStatus | 'open'): string {
  return DISPOSITION_STYLES[status]?.label ?? 'Needs Review'
}

export function formatRemediationStatus(status: string): string {
  return REMEDIATION_STATUS_LABELS[status] ?? 'In progress'
}

export function ClassificationBadge({
  classification,
}: {
  classification: FindingClassification | 'blocked_by_target_control'
}) {
  const meta = CLASSIFICATION_STYLES[classification] ?? {
    symbol: '[~]',
    label: 'Needs Review',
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

export function SeverityBadge({ severity }: { severity: FindingSeverity }) {
  const meta = SEVERITY_STYLES[severity] ?? {
    symbol: '[NOTE]',
    label: 'Note',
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

export function DispositionBadge({ status }: { status: DispositionStatus | 'open' }) {
  const meta = DISPOSITION_STYLES[status] ?? {
    symbol: '[OPEN]',
    label: 'Needs Review',
    classes: 'border-sky-400/50 bg-sky-950/60 text-sky-100',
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

export function ScanStatusBadge({ status }: { status: string }) {
  const map: Record<string, { symbol: string; label: string; classes: string }> = {
    completed: {
      symbol: '[OK]',
      label: 'Check Finished',
      classes: 'border-emerald-400/50 bg-emerald-950/70 text-emerald-100',
    },
    incomplete_blocked_by_control: {
      symbol: '[X]',
      label: 'Blocked by Target Control',
      classes: 'border-orange-400/50 bg-orange-950/70 text-orange-100',
    },
    queued: {
      symbol: '[..]',
      label: 'Waiting in Queue',
      classes: 'border-sky-400/50 bg-sky-950/70 text-sky-100',
    },
    running: {
      symbol: '[>>]',
      label: 'Checking Now',
      classes: 'border-sky-400/50 bg-sky-950/70 text-sky-100',
    },
    cancelled: {
      symbol: '[--]',
      label: 'Cancelled',
      classes: 'border-slate-500 bg-slate-800 text-slate-200',
    },
  }
  const meta = map[status] ?? {
    symbol: '[!]',
    label: 'Check Interrupted',
    classes: 'border-rose-400/50 bg-rose-950/70 text-rose-100',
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
