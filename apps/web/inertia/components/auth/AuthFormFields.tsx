import { Link } from '@inertiajs/react'
import { apiJsonRequest } from '../../lib/csrf.js'

export type AuthMode = 'login' | 'register'

interface AuthResponse {
  user: {
    id: number
    email: string
    fullName: string | null
  }
}

const FRIENDLY_AUTH_ERRORS: Record<string, string> = {
  invalid_credentials: 'That email and password did not match an account. Please try again.',
  registration_failed:
    'We could not create an account with that email. Try signing in instead or use another email.',
}

const INPUT_CLASS =
  'mt-1 block min-h-11 w-full rounded-lg border border-slate-600 bg-slate-950 px-3 py-2 text-sm text-white placeholder:text-slate-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300'

export async function submitAuthRequest(params: {
  isRegister: boolean
  email: string
  password: string
  fullName: string
  workspaceName: string
}): Promise<{ ok: true; statusMessage: string } | { ok: false; error: string }> {
  const trimmedEmail = params.email.trim()
  if (!trimmedEmail || !trimmedEmail.includes('@')) {
    return { ok: false, error: 'Please enter a valid email address.' }
  }
  if (params.password.length < 8) {
    return { ok: false, error: 'Please enter a password with at least 8 characters.' }
  }
  const payload: Record<string, unknown> = { email: trimmedEmail, password: params.password }
  if (params.isRegister && params.fullName.trim()) payload.fullName = params.fullName.trim()
  if (params.isRegister && params.workspaceName.trim()) {
    payload.workspaceName = params.workspaceName.trim()
  }
  const result = await apiJsonRequest<AuthResponse>(
    params.isRegister ? '/auth/register' : '/auth/login',
    { method: 'POST', body: payload }
  )
  if (!result.ok) {
    return { ok: false, error: FRIENDLY_AUTH_ERRORS[result.error] ?? result.error }
  }
  return {
    ok: true,
    statusMessage: params.isRegister
      ? 'Account created. Opening your Connected Apps Hub...'
      : 'Signed in. Opening your Connected Apps Hub...',
  }
}

export function AuthModeSwitcher({
  isRegister,
  onSelect,
}: {
  isRegister: boolean
  onSelect: (mode: AuthMode) => void
}) {
  return (
    <div className="flex gap-2 rounded-lg border border-slate-800 bg-slate-950 p-1">
      <button
        type="button"
        aria-pressed={!isRegister}
        onClick={() => onSelect('login')}
        className={`min-h-10 flex-1 rounded-md px-3 py-2 text-sm font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none ${
          !isRegister
            ? 'bg-sky-400 text-slate-950'
            : 'text-slate-200 hover:bg-slate-800 hover:text-white'
        }`}
      >
        Sign In
      </button>
      <button
        type="button"
        aria-pressed={isRegister}
        onClick={() => onSelect('register')}
        className={`min-h-10 flex-1 rounded-md px-3 py-2 text-sm font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none ${
          isRegister
            ? 'bg-sky-400 text-slate-950'
            : 'text-slate-200 hover:bg-slate-800 hover:text-white'
        }`}
      >
        Create Account
      </button>
    </div>
  )
}

export function RegisterExtraFields({
  fullName,
  workspaceName,
  onFullNameChange,
  onWorkspaceNameChange,
}: {
  fullName: string
  workspaceName: string
  onFullNameChange: (v: string) => void
  onWorkspaceNameChange: (v: string) => void
}) {
  return (
    <>
      <div>
        <label htmlFor="auth-full-name" className="block text-xs font-semibold text-slate-200">
          Your Name (optional)
        </label>
        <input
          id="auth-full-name"
          type="text"
          autoComplete="name"
          maxLength={120}
          value={fullName}
          onChange={(e) => onFullNameChange(e.target.value)}
          placeholder="Alex Rivera"
          className={INPUT_CLASS}
        />
      </div>
      <div>
        <label htmlFor="auth-workspace-name" className="block text-xs font-semibold text-slate-200">
          Workspace Name (optional)
        </label>
        <input
          id="auth-workspace-name"
          type="text"
          maxLength={120}
          value={workspaceName}
          onChange={(e) => onWorkspaceNameChange(e.target.value)}
          placeholder="My Studio Apps"
          className={INPUT_CLASS}
        />
      </div>
    </>
  )
}

export function CredentialsFields(props: {
  isRegister: boolean
  email: string
  password: string
  errorId: string
  hasError: boolean
  onEmailChange: (v: string) => void
  onPasswordChange: (v: string) => void
}) {
  return (
    <>
      <div>
        <label htmlFor="auth-email" className="block text-xs font-semibold text-slate-200">
          Email Address
        </label>
        <input
          id="auth-email"
          type="email"
          required
          autoComplete="email"
          maxLength={254}
          aria-invalid={props.hasError}
          aria-describedby={props.hasError ? props.errorId : undefined}
          value={props.email}
          onChange={(e) => props.onEmailChange(e.target.value)}
          placeholder="you@example.com"
          className={INPUT_CLASS}
        />
      </div>
      <div>
        <label htmlFor="auth-password" className="block text-xs font-semibold text-slate-200">
          Password {props.isRegister ? '(at least 8 characters)' : ''}
        </label>
        <input
          id="auth-password"
          type="password"
          required
          minLength={8}
          maxLength={128}
          autoComplete={props.isRegister ? 'new-password' : 'current-password'}
          aria-invalid={props.hasError}
          aria-describedby={props.hasError ? props.errorId : undefined}
          value={props.password}
          onChange={(e) => props.onPasswordChange(e.target.value)}
          placeholder="••••••••"
          className={INPUT_CLASS}
        />
      </div>
    </>
  )
}

export function AuthFooterLink({ isRegister }: { isRegister: boolean }) {
  return (
    <p className="mt-5 text-center text-xs text-slate-300">
      {isRegister ? (
        <>
          Already have an account?{' '}
          <Link
            href="/login"
            className="font-semibold text-sky-300 underline underline-offset-4 hover:text-sky-200 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300"
          >
            Sign in here
          </Link>
        </>
      ) : (
        <>
          New to GotchaSlop?{' '}
          <Link
            href="/register"
            className="font-semibold text-sky-300 underline underline-offset-4 hover:text-sky-200 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300"
          >
            Create a free workspace
          </Link>
        </>
      )}
    </p>
  )
}
