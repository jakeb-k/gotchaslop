import { Head, Link } from '@inertiajs/react'
import { AppShell } from '../components/dossier/AppShell.js'

interface HomeProps {
  stage: string
  queueDriver: string
}

const HIGHLIGHTS = [
  {
    title: 'Built for AI App Builders',
    body: 'Designed for makers shipping with Lovable, Bolt.new, v0, Replit, and Cursor — everything runs in plain English inside your browser.',
  },
  {
    title: 'Zero Setup or Config Files',
    body: 'No command line tools, no YAML files, and no pipeline wiring. Paste your app URL, connect your repository when ready, and start a check.',
  },
  {
    title: 'Honest 5-Bucket Results',
    body: 'We clearly separate verified issues from items that need a human look or were blocked by site protection — never guessing or claiming legal finality.',
  },
  {
    title: 'Fix Prompts & Key Rotation Reminders',
    body: 'Spot exposed API keys, missing database row rules, or cookie gaps early, track Fix PRs, and record when exposed keys have been rotated.',
  },
]

export default function Home({ stage, queueDriver }: HomeProps) {
  return (
    <AppShell activeNav="home">
      <Head title="GotchaSlop — Sonar for Vibe-Coders" />

      <section aria-labelledby="hero-heading" className="py-8">
        <span className="inline-flex items-center gap-2 rounded-full border border-sky-400/50 bg-sky-950/70 px-3 py-1 text-xs font-semibold text-sky-100">
          <span aria-hidden="true">[WEB]</span>
          <span>UI-First App Review • {stage}</span>
        </span>

        <h1
          id="hero-heading"
          className="mt-4 max-w-3xl text-4xl font-semibold tracking-tight text-white sm:text-5xl"
        >
          Launch-ready checks for vibe-coded apps — without touching a terminal.
        </h1>

        <p className="mt-4 max-w-2xl text-base leading-relaxed text-slate-200">
          GotchaSlop is your plain-English safety net for apps built with Lovable, Bolt.new, v0,
          Replit, and Cursor. Catch leaked secrets, unsafe database rules, and privacy-page gaps
          directly from the web hub.
        </p>

        <div className="mt-8 flex flex-wrap items-center gap-4">
          <Link
            href="/audits"
            className="inline-flex min-h-11 items-center justify-center rounded-lg bg-sky-400 px-6 py-2.5 text-sm font-semibold text-slate-950 hover:bg-sky-300 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white motion-reduce:transition-none"
          >
            Open Connected Apps Hub
          </Link>

          <Link
            href="/login"
            className="inline-flex min-h-11 items-center justify-center rounded-lg border border-slate-600 bg-slate-900 px-5 py-2.5 text-sm font-medium text-slate-100 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none"
          >
            Sign In / Create Account
          </Link>

          <a
            href="/health"
            className="inline-flex min-h-11 items-center justify-center rounded-lg border border-slate-700 bg-slate-950 px-5 py-2.5 text-sm font-medium text-slate-200 hover:bg-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-300 motion-reduce:transition-none"
          >
            Check Service Health
          </a>
        </div>
      </section>

      <section aria-labelledby="how-it-works-heading" className="mt-8">
        <h2 id="how-it-works-heading" className="text-xl font-semibold text-white">
          Why builders use the web hub
        </h2>
        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          {HIGHLIGHTS.map((item) => (
            <article
              key={item.title}
              className="rounded-xl border border-slate-700 bg-slate-900 p-5"
            >
              <h3 className="text-base font-semibold text-white">{item.title}</h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-300">{item.body}</p>
            </article>
          ))}
        </div>
      </section>

      <section aria-labelledby="runtime-status-heading" className="mt-8">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <h2 id="runtime-status-heading" className="text-sm font-semibold text-slate-200">
            Background Check Runner
          </h2>
          <p className="mt-1 text-sm text-slate-300">
            App checks run in the background so your browser stays fast and responsive (
            {queueDriver}).
          </p>
        </div>
      </section>
    </AppShell>
  )
}
