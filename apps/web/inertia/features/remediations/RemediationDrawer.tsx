import { useCallback, useEffect, useId, useRef, useState, type RefObject } from 'react'
import type { DossierFindingItemDto, RemediationSummaryDto } from '../../../app/audits/types.js'
import { apiJsonRequest } from '../../lib/csrf.js'
import { formatRemediationError } from './RemediationBadges.js'
import { RemediationDrawerPanel } from './RemediationDrawerPanel.js'

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), details > summary, [tabindex]:not([tabindex="-1"])'

interface PlanApiResponse {
  remediationPlan: RemediationSummaryDto
}

function trapDrawerFocus(event: KeyboardEvent, container: HTMLDivElement | null) {
  if (event.key !== 'Tab' || !container) return
  const focusables = [...container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)]
  if (focusables.length === 0) {
    event.preventDefault()
    container.focus()
    return
  }
  const first = focusables[0]
  const last = focusables[focusables.length - 1]
  if (
    event.shiftKey &&
    (document.activeElement === first || !container.contains(document.activeElement))
  ) {
    event.preventDefault()
    last.focus()
  } else if (
    !event.shiftKey &&
    (document.activeElement === last || !container.contains(document.activeElement))
  ) {
    event.preventDefault()
    first.focus()
  }
}

function useDrawerFocus(params: {
  open: boolean
  busy: boolean
  dialogRef: RefObject<HTMLDivElement | null>
  closeButtonRef: RefObject<HTMLButtonElement | null>
  triggerRef: RefObject<HTMLButtonElement | null>
  onClose: () => void
}) {
  const wasOpenRef = useRef(false)
  const { open, busy, dialogRef, closeButtonRef, triggerRef, onClose } = params

  useEffect(() => {
    if (open) {
      wasOpenRef.current = true
      closeButtonRef.current?.focus()
    } else if (wasOpenRef.current) {
      wasOpenRef.current = false
      triggerRef.current?.focus()
    }
  }, [open, closeButtonRef, triggerRef])

  useEffect(() => {
    if (!open) return
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape' && !busy) {
        event.preventDefault()
        onClose()
        return
      }
      trapDrawerFocus(event, dialogRef.current)
    }
    document.addEventListener('keydown', handleKeyDown)
    return () => document.removeEventListener('keydown', handleKeyDown)
  }, [open, busy, dialogRef, onClose])
}

interface RemediationDrawerProps {
  finding: DossierFindingItemDto
  onPlanUpdated?: (findingId: string, plan: RemediationSummaryDto) => void
}

export function RemediationDrawer({ finding, onPlanUpdated }: RemediationDrawerProps) {
  const titleId = useId()
  const triggerRef = useRef<HTMLButtonElement | null>(null)
  const dialogRef = useRef<HTMLDivElement | null>(null)
  const closeButtonRef = useRef<HTMLButtonElement | null>(null)

  const [open, setOpen] = useState(false)
  const [plan, setPlan] = useState<RemediationSummaryDto | null>(finding.remediationPlan)
  const [busyAction, setBusyAction] = useState<'plan' | 'pr' | null>(null)
  const [statusMessage, setStatusMessage] = useState<string | null>(null)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)

  useEffect(() => {
    setPlan(finding.remediationPlan)
  }, [finding.remediationPlan])

  const handleClose = useCallback(() => {
    setOpen(false)
  }, [])

  useDrawerFocus({
    open,
    busy: busyAction !== null,
    dialogRef,
    closeButtonRef,
    triggerRef,
    onClose: handleClose,
  })

  async function submitAction(kind: 'plan' | 'pr') {
    if (busyAction) return
    setBusyAction(kind)
    setErrorMessage(null)
    setStatusMessage(null)
    const res = await apiJsonRequest<PlanApiResponse>(
      `/findings/${finding.id}/remediations/${kind}`,
      { method: 'POST', body: {} }
    )
    setBusyAction(null)
    if (!res.ok) {
      setErrorMessage(formatRemediationError(res.error))
      return
    }
    const nextPlan = res.data.remediationPlan
    setPlan(nextPlan)
    if (kind === 'plan') {
      setStatusMessage('Fix plan and regression test preview ready.')
    } else {
      setStatusMessage(
        nextPlan.status === 'draft_pr_opened'
          ? 'Draft Fix PR opened for your review.'
          : 'Fix PR opened in your repository.'
      )
    }
    onPlanUpdated?.(finding.id, nextPlan)
  }

  return (
    <div className="mt-3">
      <button
        ref={triggerRef}
        type="button"
        onClick={() => setOpen(true)}
        className="inline-flex min-h-10 items-center rounded-lg border border-sky-400/60 bg-sky-950/60 px-4 py-2 text-xs font-semibold text-sky-100 hover:bg-sky-900/70 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none"
      >
        {plan ? 'View Fix Plan & AI Prompt' : 'Fix Plan & AI Prompt'}
      </button>

      {open && (
        <RemediationDrawerPanel
          titleId={titleId}
          finding={finding}
          plan={plan}
          busyAction={busyAction}
          statusMessage={statusMessage}
          errorMessage={errorMessage}
          dialogRef={dialogRef}
          closeButtonRef={closeButtonRef}
          onClose={handleClose}
          onGeneratePlan={() => submitAction('plan')}
          onOpenPr={() => submitAction('pr')}
        />
      )}
    </div>
  )
}
