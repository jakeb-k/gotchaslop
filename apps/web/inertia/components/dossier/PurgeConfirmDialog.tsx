import { useEffect, useId, useRef, useState, type RefObject } from 'react'
import { router } from '@inertiajs/react'
import { apiJsonRequest } from '../../lib/csrf.js'

interface PurgeConfirmDialogProps {
  resourceLabel: string
  deleteUrl: string
  redirectHref: string
  triggerLabel: string
}

interface PurgeApiResponse {
  deleted: boolean
  status: string
  error?: string
  remainingStorageKeys?: string[]
  backupExpiryAt?: string | null
}

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'

function trapDialogFocus(event: KeyboardEvent, container: HTMLDivElement | null) {
  if (event.key !== 'Tab' || !container) return
  const focusables = [...container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)]
  if (focusables.length === 0) return
  const first = focusables[0]
  const last = focusables[focusables.length - 1]
  if (
    event.shiftKey &&
    (document.activeElement === first || !container.contains(document.activeElement))
  ) {
    event.preventDefault()
    last.focus()
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault()
    first.focus()
  }
}

function useDialogFocusAndKeys(params: {
  open: boolean
  disabled: boolean
  dialogRef: RefObject<HTMLDivElement | null>
  cancelButtonRef: RefObject<HTMLButtonElement | null>
  triggerRef: RefObject<HTMLButtonElement | null>
  onClose: () => void
}) {
  const wasOpenRef = useRef(false)
  const { open, disabled, dialogRef, cancelButtonRef, triggerRef, onClose } = params

  useEffect(() => {
    if (open) {
      wasOpenRef.current = true
      cancelButtonRef.current?.focus()
    } else if (wasOpenRef.current) {
      wasOpenRef.current = false
      triggerRef.current?.focus()
    }
  }, [open, cancelButtonRef, triggerRef])

  useEffect(() => {
    if (!open) return
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape' && !disabled) {
        event.preventDefault()
        onClose()
        return
      }
      trapDialogFocus(event, dialogRef.current)
    }
    document.addEventListener('keydown', handleKeyDown)
    return () => document.removeEventListener('keydown', handleKeyDown)
  }, [open, disabled, dialogRef, onClose])
}

function PurgeConfirmPanel(props: {
  titleId: string
  resourceLabel: string
  purging: boolean
  retryPending: boolean
  statusMessage: string | null
  isError: boolean
  dialogRef: RefObject<HTMLDivElement | null>
  cancelButtonRef: RefObject<HTMLButtonElement | null>
  onConfirm: () => void
  onCancel: () => void
}) {
  return (
    <div
      ref={props.dialogRef}
      role="dialog"
      aria-modal="true"
      aria-labelledby={props.titleId}
      className="rounded-xl border border-rose-400/60 bg-slate-900 p-4"
    >
      <p id={props.titleId} className="text-sm text-slate-100">
        Delete stored findings and artifacts for <strong>{props.resourceLabel}</strong>? This cannot
        be undone.
      </p>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={props.purging}
          onClick={props.onConfirm}
          className="inline-flex min-h-10 items-center rounded-lg bg-rose-700 px-4 py-2 text-sm font-semibold text-white hover:bg-rose-600 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white motion-reduce:transition-none"
        >
          {props.purging
            ? 'Deleting...'
            : props.retryPending
              ? 'Retry Cleanup'
              : 'Yes, Delete Permanently'}
        </button>
        <button
          ref={props.cancelButtonRef}
          type="button"
          disabled={props.purging}
          onClick={props.onCancel}
          className="inline-flex min-h-10 items-center rounded-lg border border-slate-600 bg-slate-800 px-4 py-2 text-sm font-medium text-slate-100 hover:bg-slate-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none"
        >
          Cancel
        </button>
      </div>
      {props.statusMessage && props.isError && (
        <p role="alert" className="mt-2 text-xs text-rose-200">
          {props.statusMessage}
        </p>
      )}
      {props.statusMessage && !props.isError && (
        <p aria-live="polite" className="mt-2 text-xs text-emerald-200">
          {props.statusMessage}
        </p>
      )}
    </div>
  )
}

export function PurgeConfirmDialog({
  resourceLabel,
  deleteUrl,
  redirectHref,
  triggerLabel,
}: PurgeConfirmDialogProps) {
  const titleId = useId()
  const triggerRef = useRef<HTMLButtonElement | null>(null)
  const dialogRef = useRef<HTMLDivElement | null>(null)
  const cancelButtonRef = useRef<HTMLButtonElement | null>(null)

  const [confirmOpen, setConfirmOpen] = useState(false)
  const [purging, setPurging] = useState(false)
  const [statusMessage, setStatusMessage] = useState<string | null>(null)
  const [isError, setIsError] = useState(false)
  const [retryPending, setRetryPending] = useState(false)

  function closeDialog() {
    setConfirmOpen(false)
    setStatusMessage(null)
    setIsError(false)
  }

  useDialogFocusAndKeys({
    open: confirmOpen,
    disabled: purging,
    dialogRef,
    cancelButtonRef,
    triggerRef,
    onClose: closeDialog,
  })

  async function executePurge() {
    if (purging) return
    setPurging(true)
    setStatusMessage(null)
    setIsError(false)
    const result = await apiJsonRequest<PurgeApiResponse>(deleteUrl, { method: 'DELETE' })
    setPurging(false)

    if (result.ok) {
      setRetryPending(false)
      setStatusMessage('Data removed from active storage and database. Redirecting...')
      router.visit(redirectHref)
      return
    }
    setIsError(true)
    if (result.status === 503) {
      setRetryPending(true)
      setStatusMessage(
        'Some stored files are still waiting to clear. Click "Retry Cleanup" to finish deleting them.'
      )
      return
    }
    setStatusMessage(`Could not delete ${resourceLabel}: ${result.error}`)
  }

  return (
    <div className="inline-flex flex-col items-start gap-2">
      {!confirmOpen ? (
        <button
          ref={triggerRef}
          type="button"
          onClick={() => setConfirmOpen(true)}
          className="inline-flex min-h-10 items-center rounded-lg border border-rose-400/60 bg-rose-950/60 px-4 py-2 text-sm font-semibold text-rose-100 hover:bg-rose-900/70 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-rose-300 motion-reduce:transition-none"
        >
          {triggerLabel}
        </button>
      ) : (
        <PurgeConfirmPanel
          titleId={titleId}
          resourceLabel={resourceLabel}
          purging={purging}
          retryPending={retryPending}
          statusMessage={statusMessage}
          isError={isError}
          dialogRef={dialogRef}
          cancelButtonRef={cancelButtonRef}
          onConfirm={executePurge}
          onCancel={closeDialog}
        />
      )}
    </div>
  )
}
