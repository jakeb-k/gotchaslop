import { Head } from '@inertiajs/react'

interface ServerErrorProps {
  error?: { message?: string }
}

export default function ServerError({ error }: ServerErrorProps) {
  return (
    <>
      <Head title="Server Error" />
      <main className="mx-auto flex min-h-screen max-w-2xl flex-col justify-center px-6 py-16">
        <p className="text-sm font-medium text-rose-400">500</p>
        <h1 className="mt-2 text-3xl font-semibold text-white">Something went wrong</h1>
        <p className="mt-3 text-slate-400">
          {error?.message ?? 'An unexpected server error occurred.'}
        </p>
      </main>
    </>
  )
}
