import { RefreshCw, ShieldCheck } from 'lucide-react'

interface HeaderProps {
  loading: boolean
  onReload: () => Promise<void>
}

export function Header({ loading, onReload }: HeaderProps) {
  return (
    <header className="border-b border-border bg-bg/82 backdrop-blur">
      <div className="mx-auto flex w-full max-w-7xl items-center justify-between gap-4 px-4 py-4 sm:px-6 lg:px-8">
        <div className="flex min-w-0 items-center gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded bg-mirai-gradient shadow-panel">
            <ShieldCheck className="h-5 w-5 text-white" aria-hidden />
          </div>
          <div className="min-w-0">
            <h1 className="truncate text-xl font-semibold tracking-normal text-ink">SPECTRA</h1>
            <div className="h-1 w-28 rounded bg-mirai-gradient" />
          </div>
        </div>
        <button
          type="button"
          onClick={() => void onReload()}
          disabled={loading}
          className="inline-flex h-10 items-center gap-2 rounded border border-border bg-panel2 px-3 text-sm font-medium text-ink transition hover:border-mirai-pink hover:text-white disabled:cursor-wait disabled:opacity-60"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden />
          Reload
        </button>
      </div>
    </header>
  )
}

