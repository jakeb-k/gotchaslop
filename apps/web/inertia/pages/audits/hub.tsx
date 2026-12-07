import { useState } from 'react'
import { Head, Link, router } from '@inertiajs/react'
import type { HubPageProps, HubTargetSummaryDto } from '../../../app/audits/types.js'
import { AppShell } from '../../components/dossier/AppShell.js'
import { ScanStatusBadge } from '../../components/dossier/ClassificationBadge.js'
import { JurisdictionLauncher } from '../../components/dossier/JurisdictionLauncher.js'
import { apiJsonRequest } from '../../lib/csrf.js'

function AddDemoTargetButton() {
  const [adding, setAdding] = useState(false)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)

  async function handleAddDemo() {
    setAdding(true)
    setErrorMessage(null)
    const result = await apiJsonRequest('/targets', {
      method: 'POST',
      body: {
        kind: 'synthetic_showcase',
        demoSlug: 'vibe-saas-broken',
        url: 'http://demo-vibe-saas:4173',
      },
    })
    setAdding(false)
    if (!result.ok) {
      setErrorMessage(result.error)
      return
    }
    router.reload({ only: ['targets', 'totals'] })
  }

  return (
    <div className="flex flex-wrap items-center gap-3">
      <button
        type="button"
        disabled={adding}
        onClick={handleAddDemo}
        className="inline-flex min-h-10 items-center rounded-lg bg-sky-400 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-300 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white motion-reduce:transition-none"
      >
        {adding ? 'Adding Showcase Demo...' : 'Add Showcase Demo App'}
      </button>
      {errorMessage && (
        <p role="alert" className="text-xs text-rose-200">
          Could not add demo app: {errorMessage}
        </p>
      )}
    </div>
  )
}

function TargetMetricTiles({ target }: { target: HubTargetSummaryDto }) {
  return (
    <dl className="mt-4 grid gap-3 text-sm sm:grid-cols-4">
      <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
        <dt className="text-xs font-medium text-slate-300">Open Issues</dt>
        <dd className="mt-1 text-xl font-semibold text-white">{target.openIssueCount}</dd>
        <dd className="mt-1 text-xs text-slate-300">
          {target.openCountsByClassification.observed_fact} verified •{' '}
          {target.openCountsByClassification.conditional_signal} worth checking
        </dd>
      </div>
      <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
        <dt className="text-xs font-medium text-slate-300">Severity Mix</dt>
        <dd className="mt-1 text-sm font-semibold text-white">
          {target.openCountsBySeverity.critical} critical / {target.openCountsBySeverity.high} high
        </dd>
        <dd className="mt-1 text-xs text-slate-300">
          {target.openCountsBySeverity.medium} medium • {target.openCountsBySeverity.low} low
        </dd>
      </div>
      <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
        <dt className="text-xs font-medium text-slate-300">Fix PR Status</dt>
        <dd className="mt-1 text-sm font-semibold text-white">
          {target.fixPrSummary.prOpenedCount} open PRs / {target.fixPrSummary.mergedCount} merged
        </dd>
        <dd className="mt-1 text-xs text-slate-300">
          {target.fixPrSummary.totalPlans} total fix plans
        </dd>
      </div>
      <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3">
        <dt className="text-xs font-medium text-slate-300">Key Rotations</dt>
        <dd className="mt-1 text-sm font-semibold text-white">
          {target.pendingKeyRotationsCount > 0
            ? `[!] ${target.pendingKeyRotationsCount} pending`
            : '[OK] None pending'}
        </dd>
        <dd className="mt-1 min-w-0 break-all text-xs text-slate-300">
          {target.connectedRepo ? `Repo: ${target.connectedRepo}` : 'No repo linked yet'}
        </dd>
      </div>
    </dl>
  )
}

function TargetSummaryCard({ target }: { target: HubTargetSummaryDto }) {
  return (
    <article className="rounded-xl border border-slate-700 bg-slate-900 p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-lg font-semibold text-white">{target.label}</h3>
          <p className="mt-0.5 break-all text-sm text-slate-300">{target.url}</p>
        </div>
        {target.lastScan ? (
          <ScanStatusBadge status={target.lastScan.status} />
        ) : (
          <span className="inline-flex items-center rounded-md border border-slate-600 bg-slate-800 px-2.5 py-1 text-xs font-semibold text-slate-200">
            [-] Not checked yet
          </span>
        )}
      </div>

      <TargetMetricTiles target={target} />

      <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-800 pt-4">
        <p className="text-xs text-slate-300">
          {target.lastScan
            ? `Last check (${target.lastScan.jurisdiction}): ${target.lastScan.completedAt ?? target.lastScan.createdAt}`
            : 'Run your first check above to generate a review dossier.'}
        </p>
        <div className="flex flex-wrap items-center gap-2">
          <Link
            href={`/audits/targets/${target.id}`}
            className="inline-flex min-h-10 items-center rounded-lg bg-slate-100 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none"
          >
            Open Issues Queue
          </Link>
          {target.lastScan && (
            <Link
              href={`/audits/scans/${target.lastScan.id}`}
              className="inline-flex min-h-10 items-center rounded-lg border border-slate-600 bg-slate-800 px-4 py-2 text-sm font-medium text-white hover:bg-slate-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none"
            >
              Latest Review Dossier
            </Link>
          )}
        </div>
      </div>
    </article>
  )
}

export default function AuditsHub({
  workspace,
  targets,
  totals,
  jurisdictionLauncher,
}: HubPageProps) {
  return (
    <AppShell activeNav="hub" breadcrumbs={[{ label: 'Connected Apps Hub' }]}>
      <Head title="Connected Applications Hub" />

      <div>
        <h1 className="text-3xl font-semibold tracking-tight text-white">
          Connected Applications Hub
        </h1>
        <p className="mt-1 text-sm text-slate-300">
          Workspace: <strong className="text-slate-100">{workspace.name}</strong> — plain-English app
          checks, Fix PRs, and key-rotation reminders.
        </p>
      </div>

      <section aria-labelledby="workspace-totals-heading" className="mt-6">
        <h2 id="workspace-totals-heading" className="sr-only">
          Workspace Summary
        </h2>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-slate-700 bg-slate-900 p-4">
            <p className="text-xs font-medium text-slate-300">Connected Apps</p>
            <p className="mt-1 text-2xl font-semibold text-white">{totals.connectedTargets}</p>
          </div>
          <div className="rounded-xl border border-slate-700 bg-slate-900 p-4">
            <p className="text-xs font-medium text-slate-300">Open Issues</p>
            <p className="mt-1 text-2xl font-semibold text-white">{totals.openIssues}</p>
          </div>
          <div className="rounded-xl border border-slate-700 bg-slate-900 p-4">
            <p className="text-xs font-medium text-slate-300">Pending Key Rotations</p>
            <p className="mt-1 text-2xl font-semibold text-white">{totals.pendingKeyRotations}</p>
          </div>
          <div className="rounded-xl border border-slate-700 bg-slate-900 p-4">
            <p className="text-xs font-medium text-slate-300">Open Fix PRs</p>
            <p className="mt-1 text-2xl font-semibold text-white">{totals.openFixPrs}</p>
          </div>
        </div>
      </section>

      <div className="mt-6">
        <JurisdictionLauncher launcher={jurisdictionLauncher} targets={targets} />
      </div>

      <section aria-labelledby="connected-apps-heading" className="mt-8">
        <h2 id="connected-apps-heading" className="text-xl font-semibold text-white">
          Your Connected Apps
        </h2>
        {targets.length === 0 ? (
          <div className="mt-4 space-y-4 rounded-xl border border-slate-700 bg-slate-900 p-6">
            <p className="text-sm text-slate-200">
              No apps are connected to this workspace yet. Add the built-in showcase demo app in one
              click to see live runtime findings, dossiers, and Fix PRs.
            </p>
            <AddDemoTargetButton />
          </div>
        ) : (
          <div className="mt-4 space-y-4">
            {targets.map((target) => (
              <TargetSummaryCard key={target.id} target={target} />
            ))}
          </div>
        )}
      </section>
    </AppShell>
  )
}
