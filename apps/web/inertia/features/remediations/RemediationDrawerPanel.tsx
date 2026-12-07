import { useState, type RefObject } from 'react'
import type {
  DossierFindingItemDto,
  ProposedRegressionTestDto,
  RemediationSummaryDto,
} from '../../../app/audits/types.js'
import { formatRemediationStatus } from '../../components/dossier/ClassificationBadge.js'
import { ConfidenceBadge, RegressionRiskBadge } from './RemediationBadges.js'

const TEST_RUNNER_LABELS: Record<string, string> = {
  node_test: 'Node.js test runner',
  vitest: 'Vitest',
  jest: 'Jest',
  playwright: 'Playwright',
}

function formatTestRunnerLabel(runner: string): string {
  return TEST_RUNNER_LABELS[runner] ?? 'Test runner'
}

function planStatusBadgeClasses(status: string): string {
  if (status === 'failed' || status === 'regression_detected') {
    return 'border-rose-400/60 bg-rose-950/80 text-rose-100'
  }
  if (status === 'merged') {
    return 'border-emerald-400/50 bg-emerald-950/70 text-emerald-100'
  }
  return 'border-sky-400/50 bg-sky-950/70 text-sky-100'
}

function ProposedTestsList({ tests }: { tests: ProposedRegressionTestDto[] }) {
  if (tests.length === 0) {
    return (
      <p className="text-xs text-slate-300">
        Generate a Fix Plan to preview tailored regression tests for this app&apos;s test runner.
      </p>
    )
  }

  return (
    <ul className="space-y-3">
      {tests.map((testItem) => (
        <li
          key={testItem.path}
          className="rounded-lg border border-slate-700 bg-slate-950 p-3 text-xs text-slate-200"
        >
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded border border-sky-400/50 bg-sky-950/70 px-2 py-0.5 text-[11px] font-semibold text-sky-100">
              {formatTestRunnerLabel(testItem.runner)}
            </span>
            <code className="break-all font-mono text-slate-100">{testItem.path}</code>
          </div>
          <p className="mt-1.5 text-slate-300">{testItem.description}</p>
          <details className="mt-2">
            <summary className="inline-flex min-h-10 cursor-pointer items-center font-semibold text-sky-300 hover:text-sky-200 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300">
              Preview generated test code
            </summary>
            <pre className="mt-2 overflow-x-auto rounded border border-slate-800 bg-slate-900 p-3 font-mono text-[11px] text-slate-100">
              <code>{testItem.content}</code>
            </pre>
          </details>
        </li>
      ))}
    </ul>
  )
}

function DrawerActionBar(props: {
  busyAction: 'plan' | 'pr' | null
  plan: RemediationSummaryDto | null
  onGeneratePlan: () => void
  onOpenPr: () => void
}) {
  return (
    <div className="rounded-lg border border-slate-700 bg-slate-950/70 p-4">
      <p className="text-xs text-slate-300">
        <strong className="text-slate-100">Draft PR safeguard:</strong> High-risk updates (such as
        database permissions or security rules) and repositories without detected automated test
        checks (CI) open as a Draft PR so you can review and verify before merging.
      </p>
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <button
          type="button"
          disabled={props.busyAction !== null}
          onClick={props.onGeneratePlan}
          className="inline-flex min-h-10 items-center rounded-lg border border-slate-500 bg-slate-800 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-700 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none"
        >
          {props.busyAction === 'plan' ? 'Generating Plan...' : 'Generate Fix Plan'}
        </button>
        <button
          type="button"
          disabled={props.busyAction !== null}
          onClick={props.onOpenPr}
          className="inline-flex min-h-10 items-center rounded-lg bg-sky-400 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-300 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white motion-reduce:transition-none"
        >
          {props.busyAction === 'pr' ? 'Opening Fix PR...' : 'Open Fix PR'}
        </button>
        {props.plan && (
          <span
            className={`inline-flex items-center rounded-md border px-2.5 py-1 text-xs font-semibold ${planStatusBadgeClasses(props.plan.status)}`}
          >
            Status: {formatRemediationStatus(props.plan.status)}
          </span>
        )}
        {props.plan?.prUrl && (
          <a
            href={props.plan.prUrl}
            target="_blank"
            rel="noreferrer"
            className="inline-flex min-h-10 items-center font-semibold text-sky-300 underline underline-offset-4 hover:text-sky-200 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300"
          >
            View Fix PR{props.plan.prNumber ? ` #${props.plan.prNumber}` : ''} (
            {formatRemediationStatus(props.plan.status)})
            <span className="sr-only"> (opens in new tab)</span>
          </a>
        )}
      </div>
    </div>
  )
}

function PromptCopySection({ promptText }: { promptText: string }) {
  const [copyState, setCopyState] = useState<'copied' | 'failed' | null>(null)

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(promptText)
      setCopyState('copied')
    } catch {
      setCopyState('failed')
    }
  }

  return (
    <section aria-label="AI builder prompt" className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-white">Copy-Paste AI Builder Prompt</h3>
        <button
          type="button"
          disabled={!promptText}
          onClick={handleCopy}
          className="inline-flex min-h-10 items-center rounded-lg border border-slate-500 bg-slate-800 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-700 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none"
        >
          Copy Prompt
        </button>
      </div>
      <div aria-live="polite" className="min-h-4 text-xs text-emerald-200">
        {copyState === 'copied' ? 'Builder prompt copied to clipboard.' : null}
      </div>
      {copyState === 'failed' && (
        <p role="alert" className="text-xs text-rose-200">
          Could not copy automatically. Select and copy the prompt text below.
        </p>
      )}
      {promptText ? (
        <pre className="max-h-56 overflow-auto whitespace-pre-wrap rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-100">
          <code>{promptText}</code>
        </pre>
      ) : (
        <p className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs text-slate-300">
          Click &ldquo;Generate Fix Plan&rdquo; above to create a redacted, step-by-step prompt you
          can paste into Lovable, Bolt, v0, Replit, or Cursor.
        </p>
      )}
    </section>
  )
}

export function RemediationDrawerPanel(props: {
  titleId: string
  finding: DossierFindingItemDto
  plan: RemediationSummaryDto | null
  busyAction: 'plan' | 'pr' | null
  statusMessage: string | null
  errorMessage: string | null
  dialogRef: RefObject<HTMLDivElement | null>
  closeButtonRef: RefObject<HTMLButtonElement | null>
  onClose: () => void
  onGeneratePlan: () => void
  onOpenPr: () => void
}) {
  const confidence = props.plan?.confidenceLevel ?? props.finding.confidenceLevel
  const riskTier = props.plan?.regressionRiskTier ?? props.finding.regressionRiskTier

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-slate-950/80 p-0 sm:p-4">
      <div
        ref={props.dialogRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby={props.titleId}
        className="flex h-full w-full max-w-2xl flex-col overflow-y-auto rounded-none border border-slate-700 bg-slate-900 p-6 text-slate-100 shadow-2xl focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 sm:rounded-xl"
      >
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-4">
          <div>
            <p className="font-mono text-xs text-slate-300">{props.finding.ruleId}</p>
            <h2 id={props.titleId} className="mt-1 text-lg font-semibold text-white">
              {props.finding.title}
            </h2>
            <div className="mt-2 flex flex-wrap gap-2">
              <ConfidenceBadge level={confidence} />
              <RegressionRiskBadge tier={riskTier} />
            </div>
          </div>
          <button
            ref={props.closeButtonRef}
            type="button"
            disabled={props.busyAction !== null}
            onClick={props.onClose}
            className="inline-flex min-h-10 items-center rounded-lg border border-slate-600 bg-slate-800 px-3 py-2 text-xs font-semibold text-white hover:bg-slate-700 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none"
          >
            Close
          </button>
        </div>

        <div className="mt-4 space-y-5">
          <DrawerActionBar
            busyAction={props.busyAction}
            plan={props.plan}
            onGeneratePlan={props.onGeneratePlan}
            onOpenPr={props.onOpenPr}
          />
          {props.errorMessage && (
            <p
              role="alert"
              className="rounded-lg border border-rose-500/70 bg-rose-950/70 p-3 text-xs text-rose-100"
            >
              {props.errorMessage}
            </p>
          )}
          <div aria-live="polite" className="text-xs text-emerald-200">
            {props.statusMessage}
          </div>
          <PromptCopySection promptText={props.plan?.builderPrompt ?? ''} />
          <section aria-label="Proposed regression tests" className="space-y-2">
            <h3 className="text-sm font-semibold text-white">Proposed Regression Tests</h3>
            <ProposedTestsList tests={props.plan?.proposedTests ?? []} />
          </section>
        </div>
      </div>
    </div>
  )
}
