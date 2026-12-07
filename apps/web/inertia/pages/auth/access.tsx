import { useState, type FormEvent } from 'react'
import { Head } from '@inertiajs/react'
import { AppShell } from '../../components/dossier/AppShell.js'
import {
  AuthFooterLink,
  AuthModeSwitcher,
  CredentialsFields,
  RegisterExtraFields,
  submitAuthRequest,
  type AuthMode,
} from '../../components/auth/AuthFormFields.js'

interface AuthAccessProps {
  initialMode: AuthMode
}

function submitButtonLabel(isRegister: boolean, submitting: boolean): string {
  if (submitting) return isRegister ? 'Creating Account...' : 'Signing In...'
  return isRegister ? 'Create Account & Open Hub' : 'Sign In & Open Hub'
}

function AuthStatusAlerts({
  errorId,
  errorMessage,
  statusMessage,
}: {
  errorId: string
  errorMessage: string | null
  statusMessage: string | null
}) {
  return (
    <>
      {errorMessage && (
        <p
          id={errorId}
          role="alert"
          className="rounded-lg border border-rose-500/50 bg-rose-950/60 px-3 py-2 text-xs text-rose-100"
        >
          {errorMessage}
        </p>
      )}
      <div aria-live="polite">
        {statusMessage && (
          <p className="rounded-lg border border-emerald-500/50 bg-emerald-950/60 px-3 py-2 text-xs text-emerald-100">
            {statusMessage}
          </p>
        )}
      </div>
    </>
  )
}

function AuthHeading({ isRegister }: { isRegister: boolean }) {
  return (
    <>
      <h1 className="mt-5 text-2xl font-semibold tracking-tight text-white">
        {isRegister ? 'Create your GotchaSlop workspace' : 'Sign in to GotchaSlop'}
      </h1>
      <p className="mt-1 text-sm text-slate-300">
        {isRegister
          ? 'Start reviewing your apps in plain English with zero setup.'
          : 'Open your Connected Apps Hub, issues queue, and review dossiers.'}
      </p>
    </>
  )
}

export default function AuthAccess({ initialMode }: AuthAccessProps) {
  const [mode, setMode] = useState<AuthMode>(initialMode)
  const [form, setForm] = useState({ email: '', password: '', fullName: '', workspaceName: '' })
  const [submitting, setSubmitting] = useState(false)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)
  const [statusMessage, setStatusMessage] = useState<string | null>(null)

  const isRegister = mode === 'register'
  const errorId = 'auth-form-error'
  const updateField = (key: keyof typeof form, value: string) => {
    setForm((prev) => ({ ...prev, [key]: value }))
    setErrorMessage(null)
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setSubmitting(true)
    setErrorMessage(null)
    setStatusMessage(null)
    const outcome = await submitAuthRequest({ isRegister, ...form })
    if (!outcome.ok) {
      setSubmitting(false)
      setErrorMessage(outcome.error)
      return
    }
    setStatusMessage(outcome.statusMessage)
    window.location.assign('/audits')
  }

  return (
    <AppShell activeNav="auth" breadcrumbs={[{ label: isRegister ? 'Create Account' : 'Sign In' }]}>
      <Head title={isRegister ? 'Create Account — GotchaSlop' : 'Sign In — GotchaSlop'} />
      <div className="mx-auto max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6">
        <AuthModeSwitcher
          isRegister={isRegister}
          onSelect={(next) => {
            setMode(next)
            setErrorMessage(null)
            setStatusMessage(null)
          }}
        />
        <AuthHeading isRegister={isRegister} />
        <form onSubmit={handleSubmit} noValidate className="mt-6 space-y-4">
          {isRegister && (
            <RegisterExtraFields
              fullName={form.fullName}
              workspaceName={form.workspaceName}
              onFullNameChange={(v) => updateField('fullName', v)}
              onWorkspaceNameChange={(v) => updateField('workspaceName', v)}
            />
          )}
          <CredentialsFields
            isRegister={isRegister}
            email={form.email}
            password={form.password}
            errorId={errorId}
            hasError={Boolean(errorMessage)}
            onEmailChange={(v) => updateField('email', v)}
            onPasswordChange={(v) => updateField('password', v)}
          />
          <AuthStatusAlerts
            errorId={errorId}
            errorMessage={errorMessage}
            statusMessage={statusMessage}
          />
          <button
            type="submit"
            disabled={submitting}
            className="inline-flex min-h-11 w-full items-center justify-center rounded-lg bg-sky-400 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-sky-300 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white motion-reduce:transition-none"
          >
            {submitButtonLabel(isRegister, submitting)}
          </button>
        </form>
        <AuthFooterLink isRegister={isRegister} />
      </div>
    </AppShell>
  )
}
