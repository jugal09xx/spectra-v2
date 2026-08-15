import { TerminalSquare } from 'lucide-react'

export function EmptyState() {
  return (
    <section className="rounded border border-border bg-panel px-5 py-10 text-center">
      <TerminalSquare className="mx-auto h-8 w-8 text-mirai-pink" aria-hidden />
      <h2 className="mt-3 text-lg font-semibold text-ink">No projects found</h2>
      <p className="mx-auto mt-2 max-w-xl text-sm text-muted">
        Run <span className="font-mono text-ink">spectra scan</span> and reload the dashboard.
      </p>
    </section>
  )
}

