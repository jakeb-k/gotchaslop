import { Head } from '@inertiajs/react'

interface HomeProps {
  stage: string
  queueDriver: string
}

export default function Home({ stage, queueDriver }: HomeProps) {
  return (
    <>
      <Head title="Connected Applications Hub" />
      <main className="mx-auto flex min-h-screen max-w-4xl flex-col justify-center px-6 py-16">
        <span className="mb-4 inline-flex w-fit items-center rounded-full border border-sky-500/30 bg-sky-500/10 px-3 py-1 text-xs font-medium tracking-wide text-sky-300">
          {stage}
        </span>
        <h1 className="text-4xl font-semibold tracking-tight text-white">GotchaSlop</h1>
        <p className="mt-4 max-w-2xl text-base leading-relaxed text-slate-300">
          Asynchronous compliance, security-hygiene, and zero-regression Fix-PR platform powered by
          AdonisJS v6 and an isolated, stateless TypeScript audit engine.
        </p>

        <section
          aria-label="System boundaries"
          className="mt-8 grid gap-4 sm:grid-cols-2"
        >
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <h2 className="text-sm font-medium text-slate-200">Queue Boundary (C03)</h2>
            <p className="mt-1 text-sm text-slate-400">{queueDriver}</p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <h2 className="text-sm font-medium text-slate-200">Health Endpoint</h2>
            <p className="mt-1 text-sm text-slate-400">
              <a
                href="/health"
                className="text-sky-400 underline decoration-sky-400/40 underline-offset-4 hover:text-sky-300"
              >
                GET /health
              </a>
            </p>
          </div>
        </section>
      </main>
    </>
  )
}
