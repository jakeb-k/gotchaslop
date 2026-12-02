import { Head } from '@inertiajs/react'

export default function NotFound() {
  return (
    <>
      <Head title="Not Found" />
      <main className="mx-auto flex min-h-screen max-w-2xl flex-col justify-center px-6 py-16">
        <p className="text-sm font-medium text-sky-400">404</p>
        <h1 className="mt-2 text-3xl font-semibold text-white">Page not found</h1>
        <p className="mt-3 text-slate-400">
          The requested resource could not be found in this workspace.
        </p>
      </main>
    </>
  )
}
