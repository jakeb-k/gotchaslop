import { Head, Link } from '@inertiajs/react'
import type { DossierPageProps } from '../../../app/audits/types.js'
import { AppShell } from '../../components/dossier/AppShell.js'
import { ScanStatusBadge } from '../../components/dossier/ClassificationBadge.js'
import { DossierBucketSection } from '../../components/dossier/DossierBucketSection.js'
import { PurgeConfirmDialog } from '../../components/dossier/PurgeConfirmDialog.js'
import { RerunDiffBanner } from '../../features/rerun-diff/RerunDiffBanner.js'

function DossierHeader({ scan }: Pick<DossierPageProps, 'scan'>) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-4">
      <div>
        <div className="flex flex-wrap items-center gap-3">
          <ScanStatusBadge status={scan.status} />
          <span className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs font-semibold text-slate-200">
            Rules: {scan.composedProfiles.join(' + ')}
          </span>
        </div>
        <h1 className="mt-3 text-3xl font-semibold tracking-tight text-white">
          Accessible Review Dossier
        </h1>
        <p className="mt-1 text-sm text-slate-300">
          App: <strong className="text-slate-100">{scan.targetLabel}</strong>{' '}
          {scan.targetUrl && `(${scan.targetUrl})`}
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <Link
          href={`/audits/targets/${scan.targetId}`}
          className="inline-flex min-h-10 items-center rounded-lg border border-slate-600 bg-slate-800 px-4 py-2 text-sm font-medium text-white hover:bg-slate-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none"
        >
          Back to Issues Queue
        </Link>
        <PurgeConfirmDialog
          resourceLabel={`scan ${scan.id.slice(0, 8)}`}
          deleteUrl={`/scans/${scan.id}`}
          redirectHref={`/audits/targets/${scan.targetId}`}
          triggerLabel="Delete Scan Data"
        />
      </div>
    </div>
  )
}

function DossierSummaryGrid({
  scan,
  pendingKeyRotationsCount,
  fixPrSummary,
}: Pick<DossierPageProps, 'scan' | 'pendingKeyRotationsCount' | 'fixPrSummary'>) {
  return (
    <section aria-labelledby="dossier-summary-heading" className="mt-6">
      <h2 id="dossier-summary-heading" className="sr-only">
        Scan Summary
      </h2>
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-700 bg-slate-900 p-4">
          <p className="text-xs font-medium text-slate-300">Pending Key Rotations</p>
          <p className="mt-1 text-xl font-semibold text-white">{pendingKeyRotationsCount}</p>
        </div>
        <div className="rounded-xl border border-slate-700 bg-slate-900 p-4">
          <p className="text-xs font-medium text-slate-300">Fix PR Plans</p>
          <p className="mt-1 text-xl font-semibold text-white">
            {fixPrSummary.prOpenedCount} open / {fixPrSummary.totalPlans} total
          </p>
        </div>
        <div className="rounded-xl border border-slate-700 bg-slate-900 p-4">
          <p className="text-xs font-medium text-slate-300">/privacy Page Check</p>
          <p className="mt-1 text-xl font-semibold text-white">
            {scan.privacyPageStatus !== null ? `HTTP ${scan.privacyPageStatus}` : 'Not probed'}
          </p>
        </div>
        <div className="rounded-xl border border-slate-700 bg-slate-900 p-4">
          <p className="text-xs font-medium text-slate-300">Finished At</p>
          <p className="mt-1 text-sm font-semibold text-white">
            {scan.completedAt ?? scan.createdAt}
          </p>
        </div>
      </div>
    </section>
  )
}

function DossierBucketNav({ buckets }: Pick<DossierPageProps, 'buckets'>) {
  const bucketLinks = [
    { key: 'observed_facts', label: 'Observed Facts', count: buckets.observed_facts.length },
    {
      key: 'conditional_signals',
      label: 'Conditional Signals',
      count: buckets.conditional_signals.length,
    },
    { key: 'cannot_determine', label: 'Cannot Determine', count: buckets.cannot_determine.length },
    { key: 'not_assessed', label: 'Not Assessed', count: buckets.not_assessed.length },
    {
      key: 'blocked_by_target_control',
      label: 'Blocked by Target Control',
      count: buckets.blocked_by_target_control.length,
    },
  ]

  return (
    <nav
      aria-label="Review dossier buckets"
      className="mt-6 flex flex-wrap gap-2 rounded-xl border border-slate-800 bg-slate-900/70 p-3"
    >
      {bucketLinks.map((bucket) => (
        <a
          key={bucket.key}
          href={`#bucket-${bucket.key}`}
          className="inline-flex min-h-10 items-center gap-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-semibold text-slate-100 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300"
        >
          <span>{bucket.label}</span>
          <span className="rounded-full bg-slate-800 px-2 py-0.5 text-sky-200">{bucket.count}</span>
        </a>
      ))}
    </nav>
  )
}

export default function ScanReviewDossier({
  scan,
  pendingKeyRotationsCount,
  fixPrSummary,
  rerunDiff,
  buckets,
}: DossierPageProps) {
  return (
    <AppShell
      activeNav="hub"
      breadcrumbs={[
        { label: 'Connected Apps Hub', href: '/audits' },
        { label: scan.targetLabel, href: `/audits/targets/${scan.targetId}` },
        { label: 'Review Dossier' },
      ]}
    >
      <Head title={`${scan.targetLabel} — Review Dossier`} />
      <DossierHeader scan={scan} />
      <DossierSummaryGrid
        scan={scan}
        pendingKeyRotationsCount={pendingKeyRotationsCount}
        fixPrSummary={fixPrSummary}
      />
      {rerunDiff && <RerunDiffBanner rerunDiff={rerunDiff} targetId={scan.targetId} />}
      <DossierBucketNav buckets={buckets} />

      <div className="mt-6 space-y-6">
        <DossierBucketSection
          bucketKey="observed_facts"
          title="Observed Facts"
          description="Concrete issues directly seen in your running app or connected repository code."
          emptyMessage="No confirmed issues were found in this check."
          targetId={scan.targetId}
          findings={buckets.observed_facts}
        />
        <DossierBucketSection
          bucketKey="conditional_signals"
          title="Conditional Signals"
          description="Patterns that often need a closer look depending on how your app handles user consent or data."
          emptyMessage="No conditional signals were triggered in this check."
          targetId={scan.targetId}
          findings={buckets.conditional_signals}
        />
        <DossierBucketSection
          bucketKey="cannot_determine"
          title="Cannot Determine"
          description="Areas where automated inspection did not have enough context to give a clear answer."
          emptyMessage="Nothing was flagged as unable to determine."
          targetId={scan.targetId}
          findings={buckets.cannot_determine}
        />
        <DossierBucketSection
          bucketKey="not_assessed"
          title="Not Assessed"
          description="Checks that were intentionally skipped (for example, code-level checks when no GitHub repo is linked)."
          emptyMessage="All configured checks for this run were assessed."
          targetId={scan.targetId}
          findings={buckets.not_assessed}
        />
        <DossierBucketSection
          bucketKey="blocked_by_target_control"
          title="Blocked by Target Control"
          description="Stops caused by your hosting firewall, rate limits, CAPTCHA, or login walls."
          emptyMessage="No target controls blocked this scan."
          blockedItems={buckets.blocked_by_target_control}
        />
      </div>
    </AppShell>
  )
}
