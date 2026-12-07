import type { ReactNode } from 'react'
import { Link } from '@inertiajs/react'

export interface BreadcrumbItem {
  label: string
  href?: string
}

interface AppShellProps {
  children: ReactNode
  breadcrumbs?: BreadcrumbItem[]
  activeNav?: 'home' | 'hub' | 'auth'
}

function AppBreadcrumbs({ breadcrumbs }: { breadcrumbs: BreadcrumbItem[] }) {
  if (breadcrumbs.length === 0) return null
  return (
    <nav
      aria-label="Breadcrumb"
      className="mx-auto flex max-w-6xl flex-wrap items-center gap-2 border-t border-slate-800/70 px-6 py-2.5 text-sm text-slate-300"
    >
      <ol className="flex flex-wrap items-center gap-2">
        {breadcrumbs.map((crumb, index) => (
          <li key={`${crumb.label}-${index}`} className="flex items-center gap-2">
            {index > 0 && (
              <span aria-hidden="true" className="text-slate-400">
                /
              </span>
            )}
            {crumb.href ? (
              <Link
                href={crumb.href}
                className="inline-flex min-h-9 items-center rounded px-1.5 text-sky-300 underline decoration-sky-400/50 underline-offset-4 hover:text-sky-200 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300"
              >
                {crumb.label}
              </Link>
            ) : (
              <span className="font-medium text-slate-100" aria-current="page">
                {crumb.label}
              </span>
            )}
          </li>
        ))}
      </ol>
    </nav>
  )
}

export function AppShell({ children, breadcrumbs = [], activeNav = 'hub' }: AppShellProps) {
  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-4 focus:left-4 focus:z-50 focus:inline-flex focus:min-h-10 focus:items-center focus:rounded-lg focus:bg-sky-400 focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-slate-950 focus:outline-2 focus:outline-offset-2 focus:outline-white"
      >
        Skip to main content
      </a>

      <header className="border-b border-slate-800 bg-slate-900/90">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <Link
            href="/"
            className="inline-flex min-h-10 items-center gap-2 rounded-lg px-2 text-lg font-semibold tracking-tight text-white hover:text-sky-300 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none"
          >
            <span aria-hidden="true" className="rounded bg-sky-500/20 px-2 py-0.5 text-xs font-bold text-sky-300">
              GS
            </span>
            <span>GotchaSlop</span>
          </Link>

          <nav aria-label="Primary navigation" className="flex flex-wrap items-center gap-2">
            <Link
              href="/"
              aria-current={activeNav === 'home' ? 'page' : undefined}
              className={`inline-flex min-h-10 items-center rounded-lg px-4 py-2 text-sm font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none ${
                activeNav === 'home'
                  ? 'bg-slate-800 text-white'
                  : 'text-slate-200 hover:bg-slate-800/70 hover:text-white'
              }`}
            >
              Overview
            </Link>
            <Link
              href="/audits"
              aria-current={activeNav === 'hub' ? 'page' : undefined}
              className={`inline-flex min-h-10 items-center rounded-lg px-4 py-2 text-sm font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none ${
                activeNav === 'hub'
                  ? 'bg-sky-500/20 text-sky-200 border border-sky-500/40'
                  : 'text-slate-200 hover:bg-slate-800/70 hover:text-white'
              }`}
            >
              Connected Apps Hub
            </Link>
            <Link
              href="/login"
              aria-current={activeNav === 'auth' ? 'page' : undefined}
              className={`inline-flex min-h-10 items-center rounded-lg px-4 py-2 text-sm font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none ${
                activeNav === 'auth'
                  ? 'bg-sky-500/20 text-sky-200 border border-sky-500/40'
                  : 'text-slate-200 hover:bg-slate-800/70 hover:text-white'
              }`}
            >
              Sign In
            </Link>
          </nav>
        </div>

        <AppBreadcrumbs breadcrumbs={breadcrumbs} />
      </header>

      <main id="main-content" tabIndex={-1} className="mx-auto max-w-6xl px-6 py-8 focus:outline-none">
        {children}
      </main>
    </div>
  )
}
