import { useEffect, useState } from 'react'
import { Link } from '@inertiajs/react'
import type { DispositionSummaryDto, QueueIssueItemDto } from '../../../app/audits/types.js'
import {
  ClassificationBadge,
  DispositionBadge,
  SeverityBadge,
  formatRemediationStatus,
} from './ClassificationBadge.js'
import { DispositionForm } from './DispositionForm.js'

function QueueIssueMetaRow({
  issue,
  expanded,
  onToggleExpand,
}: {
  issue: QueueIssueItemDto
  expanded: boolean
  onToggleExpand: () => void
}) {
  return (
    <div className="mt-3 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-300">
      <div className="flex min-w-0 flex-wrap items-center gap-4">
        {issue.location && <span className="break-all">Location: {issue.location}</span>}
        {issue.secretFingerprintHmac && (
          <span>
            {issue.rotationAttested ? '[OK] Key rotation recorded' : '[!] Key rotation pending'}
          </span>
        )}
        {issue.remediationPlan?.prUrl && (
          <a
            href={issue.remediationPlan.prUrl}
            target="_blank"
            rel="noreferrer"
            className="inline-flex min-h-9 items-center font-semibold text-sky-300 underline underline-offset-4 hover:text-sky-200 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300"
          >
            Fix PR ({formatRemediationStatus(issue.remediationPlan.status)})
            <span className="sr-only"> (opens in new tab)</span>
          </a>
        )}
      </div>
      <button
        type="button"
        aria-expanded={expanded}
        onClick={onToggleExpand}
        className="inline-flex min-h-10 items-center rounded-lg border border-slate-600 bg-slate-950 px-3 py-2 text-xs font-semibold text-slate-100 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none"
      >
        {expanded ? 'Hide Review Controls' : 'Mark or Explain Decision'}
      </button>
    </div>
  )
}

export function QueueIssueCard({
  issue,
  onDispositionSaved,
}: {
  issue: QueueIssueItemDto
  onDispositionSaved?: (findingId: string, saved: DispositionSummaryDto) => void
}) {
  const [latestDisposition, setLatestDisposition] = useState(issue.latestDisposition)
  const [expanded, setExpanded] = useState(false)

  useEffect(() => {
    setLatestDisposition(issue.latestDisposition)
  }, [issue.latestDisposition])

  return (
    <article className="rounded-xl border border-slate-700 bg-slate-900 p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <ClassificationBadge classification={issue.classification} />
            <SeverityBadge severity={issue.severity} />
            <DispositionBadge status={latestDisposition ? latestDisposition.disposition : 'open'} />
          </div>
          <h3 className="mt-3 text-base font-semibold text-white">{issue.title}</h3>
        </div>
        <Link
          href={`/audits/scans/${issue.scanExecutionId}`}
          className="inline-flex min-h-10 items-center rounded-lg border border-slate-600 bg-slate-800 px-3 py-2 text-xs font-semibold text-white hover:bg-slate-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none"
        >
          Open in Dossier
        </Link>
      </div>

      <p className="mt-2 text-sm leading-relaxed text-slate-200">{issue.summary}</p>
      {issue.evidenceSnippet && (
        <pre className="mt-3 overflow-x-auto rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-100">
          <code>{issue.evidenceSnippet}</code>
        </pre>
      )}

      <QueueIssueMetaRow
        issue={issue}
        expanded={expanded}
        onToggleExpand={() => setExpanded((prev) => !prev)}
      />

      {latestDisposition && (
        <p className="mt-2 text-xs text-slate-300">
          <strong className="text-slate-100">Latest note:</strong> {latestDisposition.rationale}
        </p>
      )}
      {expanded && (
        <DispositionForm
          findingId={issue.id}
          initialDisposition={latestDisposition}
          onSaved={(saved) => {
            setLatestDisposition(saved)
            onDispositionSaved?.(issue.id, saved)
          }}
        />
      )}
    </article>
  )
}
