import { useEffect, useId, useRef, useState, type FormEvent, type RefObject } from 'react'
import { apiJsonRequest } from '../../lib/csrf.js'

const MAX_PROVIDER_NOTE_LENGTH = 500
const GENERIC_ROTATION_ERROR =
  'Could not record key rotation right now. Please refresh the page and try again.'

interface KeyRotationAttestationPanelProps {
  targetId: string
  findingId: string
  secretFingerprintHmac: string
  secretFingerprints?: string[]
  initiallyAttested: boolean
  onAttested?: () => void
}

const FRIENDLY_ROTATION_ERRORS: Record<string, string> = {
  invalid_secret_fingerprint: 'This credential fingerprint is not valid. Refresh and try again.',
  invalid_provider_note:
    'Please add a short note (1 to 500 characters) confirming where you rotated the key.',
  invalid_target_id: 'This application reference is invalid. Refresh the page and try again.',
  target_not_found: 'This application could not be found in your workspace.',
  workspace_not_found: 'Your workspace could not be found. Refresh the page and try again.',
  forbidden_workspace: 'You do not have permission to record key rotations in this workspace.',
  actor_required: 'Please sign in again before confirming key rotation.',
  rate_limited: 'Too many requests in a short time. Wait a moment and try again.',
}

function AttestedBanner({
  bannerRef,
  secretFingerprintHmac,
}: {
  bannerRef: RefObject<HTMLDivElement | null>
  secretFingerprintHmac: string
}) {
  return (
    <div
      ref={bannerRef}
      tabIndex={-1}
      className="mt-4 rounded-lg border border-emerald-500/50 bg-emerald-950/40 p-3 text-xs text-emerald-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-300"
    >
      <span className="font-mono font-semibold">[OK]</span> Key rotation recorded for fingerprint{' '}
      <code className="font-mono">{secretFingerprintHmac.slice(0, 12)}...</code>.
    </div>
  )
}

function RotationFormBody(props: {
  inputId: string
  errorId: string
  guidanceId: string
  counterId: string
  secretFingerprintHmac: string
  providerNote: string
  saving: boolean
  errorMessage: string | null
  onNoteChange: (val: string) => void
  onSubmit: (event: FormEvent<HTMLFormElement>) => void
}) {
  const describedBy = props.errorMessage
    ? `${props.guidanceId} ${props.errorId} ${props.counterId}`
    : `${props.guidanceId} ${props.counterId}`

  return (
    <form
      onSubmit={props.onSubmit}
      noValidate
      className="mt-4 rounded-lg border border-amber-400/60 bg-amber-950/30 p-4 text-xs text-amber-50"
    >
      <p className="font-semibold text-amber-100">
        <span aria-hidden="true" className="font-mono">
          [KEY ROTATION REQUIRED]
        </span>{' '}
        Confirm Credential Rotation
      </p>
      <p id={props.guidanceId} className="mt-1 leading-relaxed text-amber-100/90">
        <strong>Deleting a file does not deactivate a leaked key.</strong> Rotate or revoke this
        credential at your provider dashboard (for example Stripe, Supabase, or AWS), then confirm
        below before closing this issue.
      </p>
      <p className="mt-2 text-slate-200">
        Fingerprint:{' '}
        <code className="rounded bg-slate-950 px-1.5 py-0.5 font-mono text-amber-100">
          {props.secretFingerprintHmac.slice(0, 16)}...
        </code>
      </p>
      <div className="mt-3">
        <label htmlFor={props.inputId} className="block font-semibold text-slate-100">
          Where did you rotate this key? (1–{MAX_PROVIDER_NOTE_LENGTH} characters)
        </label>
        <input
          id={props.inputId}
          type="text"
          required
          maxLength={MAX_PROVIDER_NOTE_LENGTH}
          aria-invalid={Boolean(props.errorMessage)}
          aria-describedby={describedBy}
          value={props.providerNote}
          onChange={(e) => props.onNoteChange(e.target.value)}
          placeholder="e.g. Rotated Stripe test key in Stripe Dashboard and updated hosting env vars"
          className="mt-1 block min-h-10 w-full rounded-lg border border-slate-600 bg-slate-950 px-3 py-2 text-sm text-white placeholder:text-slate-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300"
        />
        <p id={props.counterId} className="mt-1 text-right text-slate-300">
          {props.providerNote.length} / {MAX_PROVIDER_NOTE_LENGTH}
        </p>
      </div>
      {props.errorMessage && (
        <p id={props.errorId} role="alert" className="mt-2 text-rose-200">
          {props.errorMessage}
        </p>
      )}
      <button
        type="submit"
        disabled={props.saving}
        className="mt-3 inline-flex min-h-10 items-center rounded-lg bg-amber-300 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-200 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white motion-reduce:transition-none"
      >
        {props.saving ? 'Recording Rotation...' : 'Confirm Key Rotated'}
      </button>
    </form>
  )
}

async function postRotationAttestations(
  targetId: string,
  fingerprints: string[],
  providerNote: string
): Promise<string | null> {
  for (const fp of fingerprints) {
    const res = await apiJsonRequest<{ attestation: { id: string } }>(
      `/targets/${targetId}/rotations`,
      { method: 'POST', body: { secretFingerprintHmac: fp, providerNote } }
    )
    if (!res.ok) {
      return FRIENDLY_ROTATION_ERRORS[res.error] ?? GENERIC_ROTATION_ERROR
    }
  }
  return null
}

export function KeyRotationAttestationPanel(props: KeyRotationAttestationPanelProps) {
  const inputId = useId()
  const errorId = useId()
  const guidanceId = useId()
  const counterId = useId()
  const attestedBannerRef = useRef<HTMLDivElement | null>(null)
  const shouldFocusBannerRef = useRef(false)

  const [attested, setAttested] = useState(props.initiallyAttested)
  const [providerNote, setProviderNote] = useState('')
  const [saving, setSaving] = useState(false)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)
  const [savedMessage, setSavedMessage] = useState<string | null>(null)

  useEffect(() => {
    setAttested(props.initiallyAttested)
  }, [props.initiallyAttested])

  useEffect(() => {
    if (attested && shouldFocusBannerRef.current) {
      shouldFocusBannerRef.current = false
      attestedBannerRef.current?.focus()
    }
  }, [attested])

  const fingerprints =
    props.secretFingerprints && props.secretFingerprints.length > 0
      ? props.secretFingerprints
      : [props.secretFingerprintHmac]

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const trimmed = providerNote.trim()
    if (!trimmed) {
      setErrorMessage('Please enter a short note confirming which provider key you rotated.')
      return
    }
    setSaving(true)
    setErrorMessage(null)
    setSavedMessage(null)
    const err = await postRotationAttestations(props.targetId, fingerprints, trimmed)
    setSaving(false)
    if (err) {
      setErrorMessage(err)
      return
    }
    shouldFocusBannerRef.current = true
    setAttested(true)
    setSavedMessage('Key rotation recorded. Run a new check to confirm the secret is gone from code.')
    props.onAttested?.()
  }

  return (
    <div>
      {attested ? (
        <AttestedBanner
          bannerRef={attestedBannerRef}
          secretFingerprintHmac={props.secretFingerprintHmac}
        />
      ) : (
        <RotationFormBody
          inputId={inputId}
          errorId={errorId}
          guidanceId={guidanceId}
          counterId={counterId}
          secretFingerprintHmac={props.secretFingerprintHmac}
          providerNote={providerNote}
          saving={saving}
          errorMessage={errorMessage}
          onNoteChange={(val) => {
            setProviderNote(val)
            setErrorMessage(null)
          }}
          onSubmit={handleSubmit}
        />
      )}
      <div
        aria-live="polite"
        className={savedMessage ? 'mt-2 text-xs text-emerald-200' : 'sr-only'}
      >
        {savedMessage ?? ''}
      </div>
    </div>
  )
}
