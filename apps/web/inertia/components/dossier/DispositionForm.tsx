import { useState, type FormEvent } from 'react'
import type { DispositionStatus } from '../../../app/dispositions/types.js'
import type { DispositionSummaryDto } from '../../../app/audits/types.js'
import { apiJsonRequest } from '../../lib/csrf.js'

const MAX_RATIONALE_LENGTH = 2000

const DISPOSITION_OPTIONS: Array<{ value: DispositionStatus; label: string }> = [
  { value: 'false_positive', label: 'False Positive (not an issue here)' },
  { value: 'not_applicable', label: 'Not Applicable (does not apply to this app)' },
  { value: 'needs_expert_review', label: 'Needs Expert Review (flag for human check)' },
  { value: 'withdrawn', label: 'Withdrawn (resolved or superseded)' },
]

interface DispositionFormProps {
  findingId: string
  initialDisposition: DispositionSummaryDto | null
  onSaved?: (saved: DispositionSummaryDto) => void
}

interface SaveDispositionResponse {
  disposition: DispositionSummaryDto
}

const FRIENDLY_ERROR_MESSAGES: Record<string, string> = {
  invalid_rationale: 'Please enter a short reason (between 1 and 2,000 characters).',
  invalid_disposition_status: 'Please choose one of the available review decisions.',
  finding_not_found: 'We could not find this item anymore. Refresh the page and try again.',
  forbidden_workspace: 'You do not have permission to update items in this workspace.',
  invalid_finding_id: 'This item identifier is not valid.',
  workspace_not_found: 'Your workspace could not be loaded. Please sign in again.',
  actor_required: 'Please sign in again before saving a review decision.',
}

function formatFriendlyDispositionError(rawError: string): string {
  return FRIENDLY_ERROR_MESSAGES[rawError] ?? rawError
}

function DispositionFields(props: {
  findingId: string
  status: DispositionStatus
  rationale: string
  hasError: boolean
  errorId: string
  counterId: string
  onStatusChange: (status: DispositionStatus) => void
  onRationaleChange: (rationale: string) => void
}) {
  const describedBy = props.hasError ? `${props.errorId} ${props.counterId}` : props.counterId
  return (
    <div className="grid gap-3 md:grid-cols-2">
      <div>
        <label
          htmlFor={`disp-status-${props.findingId}`}
          className="block text-xs font-semibold text-slate-200"
        >
          Review Decision
        </label>
        <select
          id={`disp-status-${props.findingId}`}
          value={props.status}
          onChange={(e) => props.onStatusChange(e.target.value as DispositionStatus)}
          className="mt-1 block min-h-10 w-full rounded-lg border border-slate-600 bg-slate-900 px-3 py-2 text-sm text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300"
        >
          {DISPOSITION_OPTIONS.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      </div>
      <div>
        <label
          htmlFor={`disp-rationale-${props.findingId}`}
          className="block text-xs font-semibold text-slate-200"
        >
          Reason (required, max {MAX_RATIONALE_LENGTH} characters)
        </label>
        <textarea
          id={`disp-rationale-${props.findingId}`}
          rows={2}
          required
          maxLength={MAX_RATIONALE_LENGTH}
          aria-invalid={props.hasError}
          aria-describedby={describedBy}
          value={props.rationale}
          onChange={(e) => props.onRationaleChange(e.target.value)}
          placeholder="Explain why you marked this item..."
          className="mt-1 block w-full rounded-lg border border-slate-600 bg-slate-900 px-3 py-2 text-sm text-white placeholder:text-slate-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300"
        />
        <p id={props.counterId} className="mt-1 text-right text-xs text-slate-300">
          {props.rationale.length} / {MAX_RATIONALE_LENGTH}
        </p>
      </div>
    </div>
  )
}

function DispositionFeedback({
  errorId,
  errorMessage,
  savedMessage,
}: {
  errorId: string
  errorMessage: string | null
  savedMessage: string | null
}) {
  return (
    <div className="text-xs">
      {errorMessage && (
        <p id={errorId} role="alert" className="text-rose-200">
          {errorMessage}
        </p>
      )}
      <div aria-live="polite">
        {savedMessage && <span className="text-emerald-200">{savedMessage}</span>}
      </div>
    </div>
  )
}

export function DispositionForm({
  findingId,
  initialDisposition,
  onSaved,
}: DispositionFormProps) {
  const [status, setStatus] = useState<DispositionStatus>(
    initialDisposition?.disposition ?? 'false_positive'
  )
  const [rationale, setRationale] = useState<string>(initialDisposition?.rationale ?? '')
  const [saving, setSaving] = useState(false)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)
  const [savedMessage, setSavedMessage] = useState<string | null>(null)

  const errorId = `disp-error-${findingId}`
  const counterId = `disp-counter-${findingId}`

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const trimmed = rationale.trim()
    if (!trimmed) {
      setErrorMessage('Please write a short reason before saving your review decision.')
      return
    }
    setSaving(true)
    setErrorMessage(null)
    setSavedMessage(null)
    const result = await apiJsonRequest<SaveDispositionResponse>(
      `/findings/${findingId}/dispositions`,
      { method: 'POST', body: { disposition: status, rationale: trimmed } }
    )
    setSaving(false)
    if (!result.ok) {
      setErrorMessage(`Could not save decision: ${formatFriendlyDispositionError(result.error)}`)
      return
    }
    setSavedMessage('Review decision saved.')
    if (onSaved) onSaved(result.data.disposition)
  }

  return (
    <form
      onSubmit={handleSubmit}
      noValidate
      className="mt-4 rounded-lg border border-slate-700 bg-slate-950/70 p-4"
    >
      <DispositionFields
        findingId={findingId}
        status={status}
        rationale={rationale}
        hasError={Boolean(errorMessage)}
        errorId={errorId}
        counterId={counterId}
        onStatusChange={(next) => {
          setStatus(next)
          setSavedMessage(null)
          setErrorMessage(null)
        }}
        onRationaleChange={(next) => {
          setRationale(next)
          setSavedMessage(null)
          setErrorMessage(null)
        }}
      />
      <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
        <button
          type="submit"
          disabled={saving}
          className="inline-flex min-h-10 items-center rounded-lg bg-slate-100 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-white disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none"
        >
          {saving ? 'Saving...' : 'Save Review Decision'}
        </button>
        <DispositionFeedback
          errorId={errorId}
          errorMessage={errorMessage}
          savedMessage={savedMessage}
        />
      </div>
    </form>
  )
}
