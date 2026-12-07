import { useEffect, useState, type FormEvent } from 'react'
import { Link, router } from '@inertiajs/react'
import type { JurisdictionProfile } from '@gotchaslop/audit-engine'
import type {
  HubTargetSummaryDto,
  JurisdictionPreloadView,
} from '../../../app/audits/types.js'
import { apiJsonRequest } from '../../lib/csrf.js'

interface JurisdictionLauncherProps {
  launcher: JurisdictionPreloadView
  targets: HubTargetSummaryDto[]
}

const PROFILE_LABELS: Record<JurisdictionProfile, string> = {
  AU: 'Australia (AU)',
  'US-Federal': 'United States — Federal',
  'US-CA': 'United States — California (includes US-Federal)',
}

interface LaunchScanResponse {
  scanExecutionId: string
  jobId: string
  status: string
}

function LauncherScopeBanner({ launcher }: { launcher: JurisdictionPreloadView }) {
  return (
    <p className="mt-3 rounded-lg border border-slate-700 bg-slate-950/80 p-3 text-xs leading-relaxed text-slate-300">
      <strong className="font-semibold text-slate-100">Scope note:</strong>{' '}
      {launcher.scopeBoundaryNote}
      {launcher.matchedCountry && (
        <span className="ml-1">
          (Detected request region: {launcher.matchedCountry}
          {launcher.matchedRegion ? ` / ${launcher.matchedRegion}` : ''}.)
        </span>
      )}
    </p>
  )
}

function LauncherForm(props: {
  targets: HubTargetSummaryDto[]
  availableProfiles: JurisdictionProfile[]
  selectedTargetId: string
  jurisdiction: JurisdictionProfile
  submitting: boolean
  onTargetChange: (value: string) => void
  onJurisdictionChange: (value: JurisdictionProfile) => void
  onSubmit: (event: FormEvent<HTMLFormElement>) => void
}) {
  return (
    <form onSubmit={props.onSubmit} className="mt-4 grid gap-4 md:grid-cols-3 md:items-end">
      <div>
        <label htmlFor="launcher-target" className="block text-sm font-medium text-slate-200">
          Connected Application
        </label>
        <select
          id="launcher-target"
          value={props.selectedTargetId}
          onChange={(e) => props.onTargetChange(e.target.value)}
          className="mt-1.5 block min-h-10 w-full rounded-lg border border-slate-600 bg-slate-950 px-3 py-2 text-sm text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300"
        >
          {props.targets.map((target) => (
            <option key={target.id} value={target.id}>
              {target.label}
            </option>
          ))}
        </select>
      </div>
      <div>
        <label
          htmlFor="launcher-jurisdiction"
          className="block text-sm font-medium text-slate-200"
        >
          Region Rule Set
        </label>
        <select
          id="launcher-jurisdiction"
          value={props.jurisdiction}
          onChange={(e) => props.onJurisdictionChange(e.target.value as JurisdictionProfile)}
          className="mt-1.5 block min-h-10 w-full rounded-lg border border-slate-600 bg-slate-950 px-3 py-2 text-sm text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300"
        >
          {props.availableProfiles.map((profile) => (
            <option key={profile} value={profile}>
              {PROFILE_LABELS[profile]}
            </option>
          ))}
        </select>
      </div>
      <div>
        <button
          type="submit"
          disabled={props.submitting}
          className="inline-flex min-h-10 w-full items-center justify-center rounded-lg bg-sky-400 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-300 disabled:cursor-not-allowed disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white motion-reduce:transition-none"
        >
          {props.submitting ? 'Starting Check...' : 'Start App Check'}
        </button>
      </div>
    </form>
  )
}

const LAUNCHER_ERROR_MESSAGES: Record<string, string> = {
  target_not_found: 'We could not find that connected app. Refresh the page and try again.',
  forbidden_workspace: 'You do not have permission to run checks for this workspace.',
  target_not_verified: 'Verify ownership of this app before starting a check.',
  rate_limited: 'Too many checks started recently. Please wait a moment and try again.',
}

function LauncherFeedback({
  errorMessage,
  launchedScanId,
}: {
  errorMessage: string | null
  launchedScanId: string | null
}) {
  return (
    <div className="mt-3 space-y-2">
      {errorMessage && (
        <p
          role="alert"
          className="rounded-lg border border-rose-400/50 bg-rose-950/70 p-3 text-sm text-rose-100"
        >
          {errorMessage}
        </p>
      )}
      <div aria-live="polite">
        {launchedScanId && (
          <p className="rounded-lg border border-emerald-400/50 bg-emerald-950/70 p-3 text-sm text-emerald-100">
            Check queued!{' '}
            <Link
              href={`/audits/scans/${launchedScanId}`}
              className="font-semibold underline underline-offset-4 hover:text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white"
            >
              Open Scan Review Dossier
            </Link>
          </p>
        )}
      </div>
    </div>
  )
}

export function JurisdictionLauncher({ launcher, targets }: JurisdictionLauncherProps) {
  const [selectedTargetId, setSelectedTargetId] = useState<string>(targets[0]?.id ?? '')
  const [jurisdiction, setJurisdiction] = useState<JurisdictionProfile>(launcher.defaultJurisdiction)
  const [submitting, setSubmitting] = useState(false)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)
  const [launchedScanId, setLaunchedScanId] = useState<string | null>(null)

  useEffect(() => {
    if (targets.length === 0) {
      if (selectedTargetId !== '') setSelectedTargetId('')
      return
    }
    if (!targets.some((target) => target.id === selectedTargetId)) {
      setSelectedTargetId(targets[0].id)
    }
  }, [targets, selectedTargetId])

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!selectedTargetId || submitting) return
    setSubmitting(true)
    setErrorMessage(null)
    setLaunchedScanId(null)
    const result = await apiJsonRequest<LaunchScanResponse>(`/targets/${selectedTargetId}/scans`, {
      method: 'POST',
      body: { jurisdiction },
    })
    setSubmitting(false)
    if (!result.ok) {
      const friendly = LAUNCHER_ERROR_MESSAGES[result.error] ?? result.error
      setErrorMessage(`Could not start app check: ${friendly}`)
      return
    }
    setLaunchedScanId(result.data.scanExecutionId)
    router.reload({ only: ['targets', 'totals'] })
  }

  return (
    <section
      aria-labelledby="jurisdiction-launcher-heading"
      className="rounded-xl border border-slate-700 bg-slate-900 p-6"
    >
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 id="jurisdiction-launcher-heading" className="text-lg font-semibold text-white">
            Run a New App Check
          </h2>
          <p className="mt-1 text-sm text-slate-300">
            Pick an app and region rule set below — no terminal commands or config files needed.
          </p>
        </div>
        <span className="inline-flex items-center rounded-md border border-sky-400/50 bg-sky-950/70 px-3 py-1 text-xs font-semibold text-sky-100">
          Preselected: {PROFILE_LABELS[launcher.defaultJurisdiction]}
        </span>
      </div>

      <LauncherScopeBanner launcher={launcher} />

      {targets.length === 0 ? (
        <p className="mt-4 text-sm text-slate-300">
          Connect an app target first to launch a check from the browser.
        </p>
      ) : (
        <LauncherForm
          targets={targets}
          availableProfiles={launcher.availableProfiles}
          selectedTargetId={selectedTargetId}
          jurisdiction={jurisdiction}
          submitting={submitting}
          onTargetChange={setSelectedTargetId}
          onJurisdictionChange={setJurisdiction}
          onSubmit={handleSubmit}
        />
      )}

      <LauncherFeedback errorMessage={errorMessage} launchedScanId={launchedScanId} />
    </section>
  )
}
