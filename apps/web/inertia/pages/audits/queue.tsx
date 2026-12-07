import { useEffect, useState } from 'react'
import { Head, Link, router } from '@inertiajs/react'
import type {
  DispositionSummaryDto,
  QueueIssueItemDto,
  QueuePageProps,
} from '../../../app/audits/types.js'
import { AppShell } from '../../components/dossier/AppShell.js'
import { ScanStatusBadge } from '../../components/dossier/ClassificationBadge.js'
import { PurgeConfirmDialog } from '../../components/dossier/PurgeConfirmDialog.js'
import { QueueIssueCard } from '../../components/dossier/QueueIssueCard.js'

function QueueFilterBar(props: {
  classification: string
  severity: string
  dispositionStatus: string
  shownCount: number
  totalCount: number
  onClassificationChange: (value: string) => void
  onSeverityChange: (value: string) => void
  onDispositionChange: (value: string) => void
}) {
  return (
    <section
      aria-labelledby="queue-filters-heading"
      className="mt-6 rounded-xl border border-slate-700 bg-slate-900 p-4"
    >
      <h2 id="queue-filters-heading" className="text-sm font-semibold text-white">
        Filter Current Issues
      </h2>
      <div className="mt-3 grid gap-3 sm:grid-cols-3">
        <div>
          <label htmlFor="filter-class" className="block text-xs font-medium text-slate-200">
            Evidence Type
          </label>
          <select
            id="filter-class"
            value={props.classification}
            onChange={(e) => props.onClassificationChange(e.target.value)}
            className="mt-1 block min-h-10 w-full rounded-lg border border-slate-600 bg-slate-950 px-3 py-2 text-sm text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300"
          >
            <option value="all">All types</option>
            <option value="observed_fact">Observed Fact</option>
            <option value="conditional_signal">Conditional Signal</option>
            <option value="cannot_determine">Cannot Determine</option>
            <option value="not_assessed">Not Assessed</option>
          </select>
        </div>
        <div>
          <label htmlFor="filter-sev" className="block text-xs font-medium text-slate-200">
            Severity
          </label>
          <select
            id="filter-sev"
            value={props.severity}
            onChange={(e) => props.onSeverityChange(e.target.value)}
            className="mt-1 block min-h-10 w-full rounded-lg border border-slate-600 bg-slate-950 px-3 py-2 text-sm text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300"
          >
            <option value="all">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Note</option>
          </select>
        </div>
        <div>
          <label htmlFor="filter-disp" className="block text-xs font-medium text-slate-200">
            Review Decision
          </label>
          <select
            id="filter-disp"
            value={props.dispositionStatus}
            onChange={(e) => props.onDispositionChange(e.target.value)}
            className="mt-1 block min-h-10 w-full rounded-lg border border-slate-600 bg-slate-950 px-3 py-2 text-sm text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300"
          >
            <option value="all">All review statuses</option>
            <option value="open">Needs Review</option>
            <option value="needs_expert_review">Needs Expert Review</option>
            <option value="false_positive">False Positive</option>
            <option value="not_applicable">Not Applicable</option>
            <option value="withdrawn">Withdrawn</option>
          </select>
        </div>
      </div>
      <p aria-live="polite" className="mt-3 text-xs text-slate-300">
        Showing {props.shownCount} of {props.totalCount} items from the selected check run.
      </p>
    </section>
  )
}

function QueueHeader({
  target,
  latestScan,
  selectedScanId,
  pendingKeyRotationsCount,
  fixPrSummary,
}: Pick<
  QueuePageProps,
  'target' | 'latestScan' | 'selectedScanId' | 'pendingKeyRotationsCount' | 'fixPrSummary'
>) {
  const dossierScanId = selectedScanId ?? latestScan?.id ?? null
  return (
    <div className="flex flex-wrap items-start justify-between gap-4">
      <div>
        <h1 className="text-3xl font-semibold tracking-tight text-white">{target.label}</h1>
        <p className="mt-1 break-all text-sm text-slate-300">{target.url}</p>
        <div className="mt-3 flex flex-wrap items-center gap-3 text-xs text-slate-200">
          {latestScan && <ScanStatusBadge status={latestScan.status} />}
          <span className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1">
            Pending key rotations: {pendingKeyRotationsCount}
          </span>
          <span className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1">
            Fix PRs: {fixPrSummary.prOpenedCount} open / {fixPrSummary.mergedCount} merged
          </span>
          {target.connectedRepo && (
            <span className="min-w-0 break-all rounded border border-slate-700 bg-slate-900 px-2.5 py-1">
              Repo: {target.connectedRepo}
            </span>
          )}
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        {dossierScanId && (
          <Link
            href={`/audits/scans/${dossierScanId}`}
            className="inline-flex min-h-10 items-center rounded-lg bg-sky-400 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-300 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white motion-reduce:transition-none"
          >
            Open Full Review Dossier
          </Link>
        )}
        <PurgeConfirmDialog
          resourceLabel={target.label}
          deleteUrl={`/targets/${target.id}`}
          redirectHref="/audits"
          triggerLabel="Delete App & Scan Data"
        />
      </div>
    </div>
  )
}

function RecentScansList({ recentScans }: Pick<QueuePageProps, 'recentScans'>) {
  if (recentScans.length === 0) return null
  return (
    <section aria-labelledby="recent-scans-heading" className="mt-6">
      <h2 id="recent-scans-heading" className="text-sm font-semibold text-slate-200">
        Recent Check Runs
      </h2>
      <div className="mt-2 flex flex-wrap gap-2">
        {recentScans.map((scan) => (
          <Link
            key={scan.id}
            href={`/audits/scans/${scan.id}`}
            className="inline-flex min-h-10 items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-100 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300"
          >
            <span>{scan.jurisdiction}</span>
            <ScanStatusBadge status={scan.status} />
          </Link>
        ))}
      </div>
    </section>
  )
}

function IssuesListSection({
  filteredIssues,
  totalCount,
  onDispositionSaved,
}: {
  filteredIssues: QueueIssueItemDto[]
  totalCount: number
  onDispositionSaved: (findingId: string, saved: DispositionSummaryDto) => void
}) {
  return (
    <section aria-labelledby="issues-list-heading" className="mt-6">
      <h2 id="issues-list-heading" className="text-xl font-semibold text-white">
        Current Issues Queue
      </h2>
      {filteredIssues.length === 0 ? (
        <div className="mt-4 rounded-xl border border-slate-700 bg-slate-900 p-6">
          <p className="text-sm text-slate-200">
            {totalCount === 0
              ? 'No items were recorded for this app yet. Start a check from the Hub or review a completed dossier.'
              : 'No items match the current filters. Try switching a filter back to "All".'}
          </p>
        </div>
      ) : (
        <div className="mt-4 space-y-4">
          {filteredIssues.map((issue) => (
            <QueueIssueCard
              key={issue.id}
              issue={issue}
              onDispositionSaved={onDispositionSaved}
            />
          ))}
        </div>
      )}
    </section>
  )
}

export default function TargetIssuesQueue({
  target,
  latestScan,
  selectedScanId,
  recentScans,
  issues,
  pendingKeyRotationsCount,
  fixPrSummary,
  filters,
}: QueuePageProps) {
  const [issueList, setIssueList] = useState<QueueIssueItemDto[]>(issues)
  const [classification, setClassification] = useState(filters.classification)
  const [severity, setSeverity] = useState(filters.severity)
  const [dispositionStatus, setDispositionStatus] = useState(filters.dispositionStatus)

  useEffect(() => {
    setIssueList(issues)
  }, [issues])

  function handleDispositionSaved(findingId: string, saved: DispositionSummaryDto) {
    setIssueList((prev) =>
      prev.map((item) => (item.id === findingId ? { ...item, latestDisposition: saved } : item))
    )
    router.reload({ only: ['issues'] })
  }

  const filteredIssues = issueList.filter((item) => {
    if (classification !== 'all' && item.classification !== classification) return false
    if (severity !== 'all' && item.severity !== severity) return false
    if (dispositionStatus !== 'all') {
      const current = item.latestDisposition?.disposition ?? 'open'
      if (current !== dispositionStatus) return false
    }
    return true
  })

  return (
    <AppShell
      activeNav="hub"
      breadcrumbs={[{ label: 'Connected Apps Hub', href: '/audits' }, { label: target.label }]}
    >
      <Head title={`${target.label} — Current Issues Queue`} />
      <QueueHeader
        target={target}
        latestScan={latestScan}
        selectedScanId={selectedScanId}
        pendingKeyRotationsCount={pendingKeyRotationsCount}
        fixPrSummary={fixPrSummary}
      />
      <RecentScansList recentScans={recentScans} />
      <QueueFilterBar
        classification={classification}
        severity={severity}
        dispositionStatus={dispositionStatus}
        shownCount={filteredIssues.length}
        totalCount={issueList.length}
        onClassificationChange={setClassification}
        onSeverityChange={setSeverity}
        onDispositionChange={setDispositionStatus}
      />
      <IssuesListSection
        filteredIssues={filteredIssues}
        totalCount={issueList.length}
        onDispositionSaved={handleDispositionSaved}
      />
    </AppShell>
  )
}
