import { router } from '@inertiajs/react'
import type { RerunDiffDto, RerunDiffItemDto } from '../../../app/audits/types.js'
import { KeyRotationAttestationPanel } from '../remediations/KeyRotationAttestationPanel.js'

function DiffItemList({
  items,
  prefix,
  emptyLabel,
}: {
  items: RerunDiffItemDto[]
  prefix: string
  emptyLabel: string
}) {
  if (items.length === 0) {
    return <p className="mt-2 text-xs text-slate-300">{emptyLabel}</p>
  }
  return (
    <ul className="mt-2 space-y-1.5 text-xs">
      {items.map((item) => (
        <li key={item.findingKey} className="rounded border border-slate-800 bg-slate-950/70 p-2">
          <span className="font-mono font-semibold">{prefix}</span>{' '}
          <span className="font-semibold text-white">{item.title}</span>{' '}
          <span className="font-mono text-slate-300">({item.ruleId})</span>
          {item.location && (
            <span className="block break-all text-slate-300">Location: {item.location}</span>
          )}
        </li>
      ))}
    </ul>
  )
}

const DIFF_SEVERITY_LABELS: Record<string, string> = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
  info: 'NOTE',
}

function formatDiffSeverity(severity: string): string {
  return DIFF_SEVERITY_LABELS[severity] ?? 'NOTE'
}

function RegressionAlertBanner({ rerunDiff }: { rerunDiff: RerunDiffDto }) {
  return (
    <section
      role="alert"
      aria-labelledby="rerun-regression-heading"
      className="mt-6 rounded-xl border border-rose-500 bg-rose-950/80 p-5 text-rose-100"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="rounded border border-rose-300/60 bg-rose-900 px-2 py-0.5 font-mono text-xs font-bold text-white">
          [CRITICAL REGRESSION]
        </span>
        <h2 id="rerun-regression-heading" className="text-lg font-semibold text-white">
          {rerunDiff.regressedCount} new {rerunDiff.regressedCount === 1 ? 'issue' : 'issues'}{' '}
          introduced since the previous check
        </h2>
      </div>
      <p className="mt-2 text-sm text-rose-100">
        <strong>Rollback guidance:</strong> Revert or close the Fix PR branch before merging.
        Associated fix plans have been marked as regression detected.
      </p>
      <ul className="mt-3 space-y-2 text-xs">
        {rerunDiff.regressed.map((item) => (
          <li
            key={item.findingKey}
            className="rounded-lg border border-rose-400/50 bg-rose-950 p-3 text-rose-100"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <strong className="text-sm text-white">{item.title}</strong>
              <span className="font-mono text-rose-200">
                [{formatDiffSeverity(item.severity)}] {item.ruleId}
              </span>
            </div>
            {item.location && <p className="mt-1 break-all text-rose-200">{item.location}</p>}
          </li>
        ))}
      </ul>
    </section>
  )
}

function RotationPendingList({
  items,
  targetId,
}: {
  items: RerunDiffItemDto[]
  targetId: string
}) {
  if (items.length === 0) {
    return <p className="mt-2 text-xs text-slate-300">No pending key rotations.</p>
  }
  return (
    <ul className="mt-2 space-y-2 text-xs">
      {items.map((item) => (
        <li key={item.findingKey} className="rounded border border-slate-800 bg-slate-950/70 p-2">
          <span className="font-mono font-semibold">[KEY]</span>{' '}
          <span className="font-semibold text-white">{item.title}</span>{' '}
          <span className="font-mono text-slate-300">({item.ruleId})</span>
          {item.location && (
            <span className="block break-all text-slate-300">Location: {item.location}</span>
          )}
          {item.secretFingerprintHmac && (
            <KeyRotationAttestationPanel
              findingId={item.id}
              targetId={targetId}
              secretFingerprintHmac={item.secretFingerprintHmac}
              initiallyAttested={false}
              onAttested={() => {
                router.reload({ only: ['buckets', 'pendingKeyRotationsCount', 'rerunDiff'] })
              }}
            />
          )}
        </li>
      ))}
    </ul>
  )
}

function RerunSummaryGrid({ rerunDiff, targetId }: { rerunDiff: RerunDiffDto; targetId: string }) {
  return (
    <section
      aria-labelledby="rerun-diff-heading"
      className="mt-6 rounded-xl border border-slate-700 bg-slate-900/80 p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="rerun-diff-heading" className="text-base font-semibold text-white">
          Rerun Comparison vs. Previous Check
        </h2>
        {rerunDiff.isDeterministicMatch && (
          <span className="rounded border border-sky-400/50 bg-sky-950/70 px-2.5 py-1 font-mono text-xs font-semibold text-sky-100">
            [NO CHANGE] Same results as previous check
          </span>
        )}
      </div>
      <div className="mt-4 grid gap-4 sm:grid-cols-3">
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/30 p-3">
          <p className="text-xs font-semibold text-emerald-200">[RESOLVED] Fixed &amp; Verified</p>
          <p className="mt-1 text-2xl font-semibold text-white">{rerunDiff.resolvedCount}</p>
          <DiffItemList
            items={rerunDiff.resolved}
            prefix="[OK]"
            emptyLabel="No issues resolved in this rerun yet."
          />
        </div>
        <div className="rounded-lg border border-slate-700 bg-slate-950/60 p-3">
          <p className="text-xs font-semibold text-slate-200">[OPEN] Still Present</p>
          <p className="mt-1 text-2xl font-semibold text-white">{rerunDiff.persistingCount}</p>
          <DiffItemList
            items={rerunDiff.persisting}
            prefix="[..]"
            emptyLabel="No persisting issues remain."
          />
        </div>
        <div className="rounded-lg border border-amber-400/50 bg-amber-950/30 p-3">
          <p className="text-xs font-semibold text-amber-200">
            [ROTATION PENDING] Key Rotation Required
          </p>
          <p className="mt-1 text-2xl font-semibold text-white">
            {rerunDiff.rotationRequiredCount}
          </p>
          <RotationPendingList items={rerunDiff.rotationRequired} targetId={targetId} />
        </div>
      </div>
    </section>
  )
}

export function RerunDiffBanner({
  rerunDiff,
  targetId,
}: {
  rerunDiff: RerunDiffDto
  targetId: string
}) {
  return (
    <>
      {rerunDiff.regressedCount > 0 && <RegressionAlertBanner rerunDiff={rerunDiff} />}
      <RerunSummaryGrid rerunDiff={rerunDiff} targetId={targetId} />
    </>
  )
}
